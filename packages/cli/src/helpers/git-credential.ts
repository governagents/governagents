import { readFileSync, realpathSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { parseGitConfig } from '../hook/ecd';
import { fetchLeaseCredential, helperDaemonRequest } from '../daemon/client';
import { daemonApi } from '../daemon/control-plane';
import { currentAccount, loadHookConfig } from '../hook/config';
import type { DaemonCredential, DaemonRequest } from '../daemon/protocol';
import { parentGitArgv } from './process-argv';
import { installGitCredentialConfig } from '../writers/git-credential';
import { installedBinary } from '../writers/common';
import { loadMachineWriterEnv } from '../writers';
import { proxyCredentialRoute } from '@governagents/agent-identity/token-family';
import { parseCredentialClientConfig, type CredentialClientSource } from '@governagents/broker';
import { credentialField, personalLogin, personalLoginResult } from './personal-git-login';

const MAX_INPUT = 64 * 1024;
const missing = (e: unknown) => e && typeof e === 'object' && 'code' in e && e.code === 'ENOENT';
function read(file: string): string | null {
  try {
    if (statSync(file).size > MAX_INPUT) throw new Error('git configuration is too large to check safely');
    return readFileSync(file, 'utf8');
  } catch (e) { if (missing(e)) return null; throw e; }
}

/**
 * Refuses a repository whose own configuration could pass the credential to another program: a `credential.helper` of
 * its own (Git hands every helper the token to store), an include this cannot follow, or an environment override.
 * Git hooks are no reason to refuse (December 2026): our own push check is one, and so is every husky repository. Git
 * never gives a hook the credential, and a hook that asks for one is refused by the walk to the Git command
 * (`gitWalk`, ./process-argv.ts).
 */
export function checkGitRepository(cwd: string, env: Readonly<Record<string, string | undefined>>, platform: string = process.platform): void {
  // Windows variable names ignore case (`git_dir` is `GIT_DIR` there).
  const name = (k: string) => (platform === 'win32' ? k.toUpperCase() : k);
  if (Object.keys(env).some((k) => (name(k).startsWith('GIT_CONFIG') || ['GIT_COMMON_DIR', 'GIT_WORK_TREE'].includes(name(k))) && env[k] !== undefined)) {
    throw new Error('git environment configuration overrides are refused');
  }
  // git sets GIT_DIR for its own transport (`git remote-https`), so every helper it runs inherits it: the
  // repository the fetch or push works in. Only that one is accepted (the repository found from cwd, checked below);
  // a GIT_DIR naming anything else is still an override.
  const gitDirEnv = Object.keys(env).filter((k) => name(k) === 'GIT_DIR' && env[k] !== undefined).map((k) => env[k]!);
  let dir = resolve(cwd), gitDir: string | null = null;
  for (;;) {
    const candidate = join(dir, '.git');
    try {
      if (statSync(candidate).isDirectory()) gitDir = candidate;
      else {
        const match = /^gitdir: ([^\r\n]+)\s*$/.exec(read(candidate) ?? '');
        if (!match) throw new Error('invalid gitdir file');
        gitDir = resolve(dir, match[1]!);
      }
      break;
    } catch (e) { if (!missing(e)) throw e; }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  if (gitDirEnv.length && (gitDirEnv.length > 1 || !gitDir || !samePath(resolve(cwd, gitDirEnv[0]!), gitDir))) throw new Error('git environment configuration overrides are refused');
  if (!gitDir) return; // clone has no repository yet.
  const commonPath = read(join(gitDir, 'commondir'))?.trim();
  const common = commonPath ? resolve(gitDir, commonPath) : gitDir;
  for (const file of new Set([join(common, 'config'), join(gitDir, 'config.worktree')])) {
    const config = parseGitConfig((read(file) ?? '').replace(/\\\r?\n/g, ''));
    if ([...config.keys()].some((k) => /^credential(?:\..+)?\.helper$/i.test(k))) throw new Error('repository sets credential.helper');
    if ([...config.keys()].some((k) => /^(include|includeif)\./i.test(k))) throw new Error('repository git config includes another file; cannot verify credential isolation');
  }
}

/** Whether two paths name the same directory, through symlinks (macOS's /tmp is /private/tmp). */
function samePath(a: string, b: string): boolean {
  if (a === b) return true;
  try { return realpathSync(a) === realpathSync(b); } catch { return false; }
}

export function parseGitCredential(text: string, proxyEndpoint?: string): { host: string; repo: string } {
  if (Buffer.byteLength(text) > MAX_INPUT || text.includes('\0')) throw new Error('invalid git credential input');
  const fields = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    if (line === '') break;
    const at = line.indexOf('=');
    if (at < 1) throw new Error('invalid git credential field');
    const key = line.slice(0, at);
    if (fields.has(key) && ['protocol', 'host', 'path'].includes(key)) throw new Error('duplicate git credential field');
    fields.set(key, line.slice(at + 1));
  }
  let path = fields.get('path') ?? '';
  if (proxyEndpoint) {
    const url = new URL(proxyEndpoint);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/'
      || fields.get('host') !== url.host || !path.startsWith('github.com/')) throw new Error('invalid GitHub proxy destination');
    path = path.slice('github.com/'.length);
  } else if (fields.get('host') !== 'github.com') throw new Error('only https://github.com is supported');
  if (fields.get('protocol') !== 'https') throw new Error('only HTTPS is supported');
  const repo = path.replace(/\.git$/, '');
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo) || repo.length > 256 || repo.split('/').some((s) => s === '.' || s === '..')) {
    throw new Error('repository path is required; set credential.https://github.com.useHttpPath=true');
  }
  return { host: 'github.com', repo };
}

/** Variables a coding agent sets in the commands it runs (docs/dev/unattended-runs.md), and the hook's own lease nonce. */
const AGENT_VARIABLES = ['SWAYANTRA_LEASE', 'CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT', 'CODEX_CI', 'CODEX_THREAD_ID', 'CURSOR_AGENT', 'COPILOT_AGENT_PROMPT', 'GITHUB_COPILOT_GIT_TOKEN'] as const;

/** What the helper needs to hand a Git command over to the login this machine already has. */
export interface PersonalGitLogin {
  /** Whether a coding agent runs this command: its variables, or a recorded session among the parent processes. */
  agentAsks(): Promise<boolean>;
  /** The workspace's credential sources, from the control plane. */
  sources(): Promise<readonly CredentialClientSource[]>;
  login(input: string): Promise<string>;
  result(operation: 'store' | 'erase', input: string): Promise<void>;
}

export interface GitCredentialDeps {
  install?(): Promise<void>;
  /** Absent: every command needs a lease (no hand over). */
  personal?: PersonalGitLogin;
  input(): Promise<string>;
  argv(): Promise<string[]>;
  checkRepository(): void;
  nonce(): string | undefined;
  fetch(request: Extract<DaemonRequest, { op: 'fetch' }>): Promise<DaemonCredential>;
  out(text: string): void;
  err(text: string): void;
}

function personalGitLogin(): PersonalGitLogin {
  return {
    async agentAsks() {
      if (AGENT_VARIABLES.some((name) => !!process.env[name])) return true;
      // An empty scan changes nothing; the daemon answers it only inside a recorded agent session.
      const session = helperDaemonRequest({ op: 'scan', output: '' }).then((reply) => 'ok' in reply && reply.ok, () => false);
      return Promise.race([session, new Promise<boolean>((resolve) => { setTimeout(() => resolve(false), 5000).unref(); })]);
    },
    async sources() {
      const loadConfig = process.platform === 'win32' ? await (await import('../daemon/windows-calls')).windowsConfigLoader() : () => {
        const account = currentAccount();
        return account.ok ? loadHookConfig(account.account) : account;
      };
      const loaded = loadConfig();
      if (!loaded.ok) throw new Error(loaded.reason);
      const runtimes = Object.keys(loaded.config.runtimeAgents ?? {}), api = daemonApi({ loadConfig: () => loaded });
      const lists = await Promise.all((runtimes.length ? runtimes : ['claude-code']).map(async (runtime) => parseCredentialClientConfig(await api.request(runtime, 'GET', '/client-config'))));
      return lists.flat();
    },
    login: (input) => personalLogin(input),
    result: (operation, input) => personalLoginResult(operation, input),
  };
}

export function gitCredentialDeps(): GitCredentialDeps {
  return {
    personal: personalGitLogin(),
    async install() {
      const binary = installedBinary();
      if (!binary) throw new Error('install the GitHub helper from the installed binary, not Bun');
      await installGitCredentialConfig(await loadMachineWriterEnv('user'), binary);
    },
    async input() {
      let size = 0;
      const chunks: Buffer[] = [];
      for await (const chunk of process.stdin) {
        const bytes = Buffer.from(chunk); size += bytes.length;
        if (size > MAX_INPUT) throw new Error('git credential input too large');
        chunks.push(bytes);
      }
      return Buffer.concat(chunks).toString('utf8');
    },
    argv: parentGitArgv,
    checkRepository: () => checkGitRepository(process.cwd(), process.env),
    nonce: () => process.env.SWAYANTRA_LEASE,
    // 7.5.1: the managed daemon's socket when it runs as a separate user; the user daemon's otherwise. The pipe on Windows.
    fetch: fetchLeaseCredential,
    out: (s) => { process.stdout.write(s); },
    err: (s) => { process.stderr.write(`governagents git-credential: ${s}\n`); },
  };
}

/** Whether the workspace gives out short lived GitHub keys for the asked repository's owner. */
async function keyIsGivenOut(input: string, personal: PersonalGitLogin, deps: GitCredentialDeps): Promise<boolean> {
  try {
    const owner = credentialField(input, 'path')?.split('/')[0]?.toLowerCase();
    return (await personal.sources()).some((s) => s.provider === 'github-app' && (!owner || !s.targets.repoOwner || s.targets.repoOwner.toLowerCase() === owner));
  } catch (e) {
    deps.err(`could not ask which repositories have a key of their own (${e instanceof Error ? e.message.replace(/[\r\n\0]/g, ' ').slice(0, 200) : 'unknown error'}); using this machine's GitHub login`);
    return false;
  }
}

/** This machine's own login for the asked repository. Nothing known, or an error: no answer, and Git asks the person itself. */
async function handOver(input: string, personal: PersonalGitLogin, deps: GitCredentialDeps): Promise<number> {
  try { deps.out(await personal.login(input)); } catch { /* Git asks on the terminal */ }
  return 0;
}

export async function gitCredentialMain(args: string[], deps: GitCredentialDeps = gitCredentialDeps()): Promise<number> {
  if (args.length === 1 && args[0] === '--install') {
    try {
      if (!deps.install) throw new Error('GitHub helper installer unavailable');
      await deps.install(); return 0;
    } catch (e) { deps.err(e instanceof Error ? e.message : 'GitHub helper installation failed'); return 1; }
  }
  if (args.length === 1 && (args[0] === 'store' || args[0] === 'erase') && deps.personal) {
    try {
      const input = await deps.input();
      // A leased token is never kept, and refusing one says nothing about the person's own login.
      if (credentialField(input, 'username') !== 'x-access-token') await deps.personal.result(args[0], input);
    } catch { /* Git ignores what a helper does here */ }
    return 0;
  }
  if (args.length === 1 && args[0] !== 'get') return 0; // Git requires unsupported operations to be ignored.
  let input: string | undefined;
  // A command the hook leased carries its nonce, and the proxy takes no login but a leased one: neither is handed over.
  const personal = args.length === 1 && !deps.nonce() ? deps.personal : undefined;
  try {
    const proxyEndpoint = args.length === 3 && args[0] === '--proxy' ? args[1] : undefined;
    const operation = proxyEndpoint ? args[2] : args[0];
    if (operation === 'store' || operation === 'erase') return 0;
    if (operation !== 'get' || (proxyEndpoint ? args.length !== 3 : args.length !== 1)) throw new Error('expected get, store or erase');
    input = await deps.input();
    if (personal && !(await personal.agentAsks())) return handOver(input, personal, deps);
    const git = parseGitCredential(input, proxyEndpoint);
    deps.checkRepository();
    const argv = await deps.argv(), nonce = deps.nonce();
    const credential = await deps.fetch({ op: 'fetch', source: { git }, argv, ...(nonce ? { nonce } : {}) });
    if (credential.provider !== 'github-app' || !credential.secret || /[\r\n\0]/.test(credential.secret)) throw new Error('daemon returned an invalid GitHub credential');
    if (proxyEndpoint ? credential.delivery !== 'proxied' || !proxyCredentialRoute(credential.secret) : credential.delivery === 'proxied' || !!proxyCredentialRoute(credential.secret)) {
      throw new Error('GitHub credential delivery does not match the destination');
    }
    deps.out(`username=x-access-token\npassword=${credential.secret}\n\n`);
    return 0;
  } catch (e) {
    // An agent in a workspace that gives out no key for this repository: the policy has decided on the command already.
    if (personal && input !== undefined && !(await keyIsGivenOut(input, personal, deps))) return handOver(input, personal, deps);
    deps.out('quit=true\n\n');
    deps.err(e instanceof Error ? e.message.replace(/[\r\n\0]/g, ' ').slice(0, 400) : 'credential request failed');
    return 1;
  }
}
