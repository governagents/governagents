/**
 * `governagents oidc-exchange --provider github-actions --tenant <slug> --runtime <runtime> --url <https origin>`: run from a GitHub Actions job, typically the
 * repository's `.github/workflows/copilot-setup-steps.yml`, before the Copilot cloud agent starts.
 *
 *   1. Asks GitHub for the job's OIDC token, with the audience set to the tenant's gateway URL
 *      (`<url>/t/<slug>`), through the two variables the runner sets when the job has
 *      `permissions: id-token: write`: `ACTIONS_ID_TOKEN_REQUEST_URL` (with `&audience=` appended)
 *      and `ACTIONS_ID_TOKEN_REQUEST_TOKEN` (a bearer for that request). The answer is JSON whose
 *      `value` is the token (docs.github.com, "OpenID Connect reference" and "Configuring OpenID
 *      Connect in cloud providers").
 *   2. Generates an Ed25519 key here (`generateAgentKeypair`); the private key never leaves the
 *      runner.
 *   3. Exchanges the token and the public key at `POST <url>/t/<slug>/agent/oidc/github-actions`
 *      for a short-lived key of the agent the repository's trust names (`{ agentId, keyId,
 *      expiresAt, apiBase, headers, runtime }`).
 *   4. Writes the key (PKCS#8 PEM) and the config file the hook reads (`../hook/config.ts`), both mode 0600 in a 0700 `~/.swayantra`, where `~` is the home of the
 *      OS account from the account database, never `$HOME`, exactly as the hook resolves it. The
 *      config is checked with the hook's own parser before it is written.
 *
 * The host is pinned here, in the setup step: `--url` is the only place the control plane's
 * origin comes from, it must be https, and the written config pins its host. No `SWAYANTRA_*`
 * variable is read, so a repository or an agent cannot redirect the exchange or the hook. When the
 * server answers with another `apiBase` (a region-pinned tenant), nothing is written: pin that
 * host in the setup step instead.
 *
 * The credential is readable by the agent: the setup step and the cloud agent run as the same OS
 * account on the same runner, so the agent can read `~/.swayantra/agent.pem` and sign requests as
 * this agent until the key expires (60 minutes by default, 360 at most), from this run only (the
 * server binds the key to the repository and the run, and allows one exchange per run attempt for
 * as long as the attempt can mint tokens; removing the trust revokes the key at once).
 * `docs/dev/github-actions-oidc.md` says so, and also why no cloud-provider trust may accept this
 * job's own OIDC tokens (the job's `id-token: write` may be the agent's too).
 *
 * Exit codes: 0 written; 1 refused (the server, GitHub or the account); 2 bad arguments.
 * Open source (`packages/cli`): no tenant or database code.
 */
import { chmodSync, closeSync, fsyncSync, lstatSync, mkdirSync, openSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import { generateAgentKeypair } from '@governagents/agent-identity';
import { CONFIG_VERSION, currentAccount, parseHookConfig, userConfigFile, type AccountResult, type OsAccount } from '../hook/config';

export const OIDC_EXCHANGE_PROVIDERS = ['github-actions'] as const;
/** The runtimes a key may be for: the coding-agent runtimes of the hook contract. */
export const OIDC_EXCHANGE_RUNTIMES = ['claude-code', 'cursor', 'codex', 'copilot-cli', 'copilot-vscode', 'copilot-cloud-agent'] as const;
/** The key file, next to the config in `~/.swayantra`. */
export const OIDC_KEY_FILE = 'agent.pem';
const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);
const KEY_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface OidcExchangeArgs {
  provider: (typeof OIDC_EXCHANGE_PROVIDERS)[number];
  tenant: string;
  runtime: (typeof OIDC_EXCHANGE_RUNTIMES)[number];
  /** The control plane's https origin, pinned in the setup step. */
  origin: string;
}

export const OIDC_EXCHANGE_USAGE = 'usage: governagents oidc-exchange --provider github-actions --tenant <slug> --runtime <runtime> --url <https://control-plane-host>';

/** Parse the flags. `allowHttpLoopback` is for tests only (a stub control plane on 127.0.0.1). */
export function parseOidcExchangeArgs(argv: string[], opts: { allowHttpLoopback?: boolean } = {}): { ok: true; args: OidcExchangeArgs } | { ok: false; error: string } {
  const flags = new Map<string, string>();
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!;
    if (!a.startsWith('--')) return { ok: false, error: `unexpected argument ${a}` };
    const name = a.slice(2);
    if (!['provider', 'tenant', 'runtime', 'url'].includes(name)) return { ok: false, error: `unknown flag ${a}` };
    const v = argv[i + 1];
    if (v === undefined || v.startsWith('--')) return { ok: false, error: `${a} needs a value` };
    if (flags.has(name)) return { ok: false, error: `${a} given twice` };
    flags.set(name, v);
    i += 1;
  }
  const provider = flags.get('provider');
  if (!provider || !(OIDC_EXCHANGE_PROVIDERS as readonly string[]).includes(provider)) return { ok: false, error: `--provider must be one of ${OIDC_EXCHANGE_PROVIDERS.join(', ')}` };
  const tenant = flags.get('tenant');
  if (!tenant || !SLUG_RE.test(tenant)) return { ok: false, error: '--tenant must be the tenant slug' };
  const runtime = flags.get('runtime');
  if (!runtime || !(OIDC_EXCHANGE_RUNTIMES as readonly string[]).includes(runtime)) return { ok: false, error: `--runtime must be one of ${OIDC_EXCHANGE_RUNTIMES.join(', ')}` };
  const raw = flags.get('url');
  if (!raw) return { ok: false, error: '--url is required: the control plane\'s https origin, pinned in the setup step' };
  let url: URL;
  try { url = new URL(raw); } catch { return { ok: false, error: '--url is not a URL' }; }
  const httpOk = url.protocol === 'http:' && opts.allowHttpLoopback === true && LOOPBACK_HOSTS.has(url.hostname);
  if (url.protocol !== 'https:' && !httpOk) return { ok: false, error: '--url must be https' };
  if (url.username || url.password || url.search || url.hash || (url.pathname !== '/' && url.pathname !== '')) return { ok: false, error: '--url must be an origin only: no path, query, fragment or credentials' };
  return { ok: true, args: { provider: provider as OidcExchangeArgs['provider'], tenant, runtime: runtime as OidcExchangeArgs['runtime'], origin: url.origin } };
}

/** The audience the token is requested for: the tenant's gateway URL (the server pins the same value). */
export function githubActionsAudience(origin: string, tenant: string): string {
  return `${origin.replace(/\/+$/, '')}/t/${tenant}`;
}

/** The only two environment variables this command reads, both set by the GitHub Actions runner. */
export const GITHUB_ID_TOKEN_ENV = ['ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN'] as const;

export interface ExchangeAnswer {
  agentId: string;
  keyId: string;
  expiresAt: string;
  apiBase: string;
  runtime?: string;
}

export interface OidcExchangeDeps {
  /** Reads one variable; only `GITHUB_ID_TOKEN_ENV` are ever asked for. */
  env: (name: (typeof GITHUB_ID_TOKEN_ENV)[number]) => string | undefined;
  fetch: (url: string, init: { method: string; headers: Record<string, string>; body?: string }) => Promise<{ ok: boolean; status: number; json: () => Promise<unknown> }>;
  account: () => AccountResult;
  /** Writes `content` to `file` at mode 0600, replacing it atomically; creates `dir` at 0700 first. */
  writePrivate: (dir: string, file: string, content: string) => void;
  write: (line: string) => void;
  warn: (line: string) => void;
  /** Test builds only: accept a plain-http loopback `--url`. */
  allowHttpLoopback?: boolean;
}

export interface OidcExchangeResult {
  code: 0 | 1 | 2;
  configPath?: string;
  keyPath?: string;
  answer?: ExchangeAnswer;
}

const isObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/** Request the job's OIDC token for `audience` (GET `<ACTIONS_ID_TOKEN_REQUEST_URL>&audience=<aud>`, bearer `ACTIONS_ID_TOKEN_REQUEST_TOKEN`). */
export async function requestGithubIdToken(deps: Pick<OidcExchangeDeps, 'env' | 'fetch'>, audience: string): Promise<{ ok: true; token: string } | { ok: false; error: string }> {
  const requestUrl = deps.env('ACTIONS_ID_TOKEN_REQUEST_URL');
  const requestToken = deps.env('ACTIONS_ID_TOKEN_REQUEST_TOKEN');
  if (!requestUrl || !requestToken) return { ok: false, error: 'no GitHub Actions OIDC token is available: run this in a GitHub Actions job with `permissions: id-token: write`' };
  let url: URL;
  try { url = new URL(requestUrl); } catch { return { ok: false, error: 'ACTIONS_ID_TOKEN_REQUEST_URL is not a URL' }; }
  if (url.protocol !== 'https:') return { ok: false, error: 'ACTIONS_ID_TOKEN_REQUEST_URL is not https' };
  url.searchParams.set('audience', audience);
  let res: Awaited<ReturnType<OidcExchangeDeps['fetch']>>;
  try {
    res = await deps.fetch(url.toString(), { method: 'GET', headers: { authorization: `Bearer ${requestToken}`, accept: 'application/json; api-version=2.0' } });
  } catch (err) {
    return { ok: false, error: `could not reach GitHub for the OIDC token: ${(err as Error).message}` };
  }
  if (!res.ok) return { ok: false, error: `GitHub refused the OIDC token request (HTTP ${res.status})` };
  const body = await res.json().catch(() => null);
  const token = isObject(body) ? body.value : undefined;
  if (typeof token !== 'string' || token.split('.').length !== 3) return { ok: false, error: 'GitHub\'s answer carried no token' };
  return { ok: true, token };
}

/** The whole command. Never prints the token or the private key. */
export async function oidcExchange(argv: string[], deps: OidcExchangeDeps): Promise<OidcExchangeResult> {
  const parsed = parseOidcExchangeArgs(argv, { allowHttpLoopback: deps.allowHttpLoopback });
  if (!parsed.ok) {
    deps.warn(`governagents oidc-exchange: ${parsed.error}`);
    deps.warn(OIDC_EXCHANGE_USAGE);
    return { code: 2 };
  }
  const { args } = parsed;
  const account = deps.account();
  if (!account.ok) { deps.warn(`governagents oidc-exchange: ${account.reason}`); return { code: 1 }; }

  const audience = githubActionsAudience(args.origin, args.tenant);
  const idToken = await requestGithubIdToken(deps, audience);
  if (!idToken.ok) { deps.warn(`governagents oidc-exchange: ${idToken.error}`); return { code: 1 }; }

  const keypair = generateAgentKeypair();
  const endpoint = `${args.origin}/t/${args.tenant}/agent/oidc/github-actions`;
  let res: Awaited<ReturnType<OidcExchangeDeps['fetch']>>;
  try {
    res = await deps.fetch(endpoint, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify({ token: idToken.token, publicKey: keypair.publicKey }) });
  } catch (err) {
    deps.warn(`governagents oidc-exchange: could not reach ${args.origin}: ${(err as Error).message}`);
    return { code: 1 };
  }
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    const reason = isObject(body) ? String(body.reason ?? body.error ?? '') : '';
    const message = isObject(body) && typeof body.message === 'string' ? body.message : '';
    deps.warn(`governagents oidc-exchange: the control plane refused the exchange (HTTP ${res.status}${reason ? `, ${reason}` : ''})${message ? `: ${message}` : ''}`);
    return { code: 1 };
  }
  if (!isObject(body) || typeof body.agentId !== 'string' || typeof body.keyId !== 'string' || typeof body.expiresAt !== 'string' || typeof body.apiBase !== 'string') {
    deps.warn('governagents oidc-exchange: the control plane\'s answer is not an exchange result');
    return { code: 1 };
  }
  const answer: ExchangeAnswer = { agentId: body.agentId, keyId: body.keyId, expiresAt: body.expiresAt, apiBase: body.apiBase, runtime: typeof body.runtime === 'string' ? body.runtime : undefined };
  if (answer.apiBase.replace(/\/+$/, '') !== args.origin) {
    deps.warn(`governagents oidc-exchange: the tenant's API base is ${answer.apiBase}, not the pinned ${args.origin}; nothing written. Pin that host in the setup step (--url).`);
    return { code: 1 };
  }
  if (answer.runtime && answer.runtime !== args.runtime) {
    deps.warn(`governagents oidc-exchange: the repository's trust is for the ${answer.runtime} runtime, not ${args.runtime}; nothing written.`);
    return { code: 1 };
  }

  const written = writeHookFiles(account.account, args, answer, keypair.privateKeyPem, deps);
  if (!written.ok) { deps.warn(`governagents oidc-exchange: ${written.error}`); return { code: 1 }; }
  deps.write(`governagents oidc-exchange: agent ${answer.agentId} key ${answer.keyId} (${args.runtime}) until ${answer.expiresAt}; config ${written.configPath}, key ${written.keyPath} (mode 0600). This key is readable by the agent on this runner, for this run only.`);
  return { code: 0, configPath: written.configPath, keyPath: written.keyPath, answer };
}

/**
 * The config text the hook will read for this key (version 1, a user install). With the exchange's
 * `keyId` it also names the key: the hook and the bridge send it as the unsigned
 * `x-swayantra-key-id` hint, so the server verifies this run's key first among the agent's live keys.
 */
export function hookConfigFor(args: OidcExchangeArgs, answer: Pick<ExchangeAnswer, 'agentId'> & Partial<Pick<ExchangeAnswer, 'keyId'>>, keyPath: string): string {
  const host = new URL(args.origin).host;
  // A key id the server sent that is not a uuid is left out: the hint is optional, and the hook's parser would refuse it.
  const keyId = typeof answer.keyId === 'string' && KEY_ID_RE.test(answer.keyId) ? answer.keyId.toLowerCase() : null;
  return `${JSON.stringify({ version: CONFIG_VERSION, url: args.origin, tenant: args.tenant, agentId: answer.agentId, keyPath, ...(keyId ? { keyId } : {}), pinnedHost: host }, null, 2)}\n`;
}

function writeHookFiles(account: OsAccount, args: OidcExchangeArgs, answer: ExchangeAnswer, privateKeyPem: string, deps: OidcExchangeDeps): { ok: true; configPath: string; keyPath: string } | { ok: false; error: string } {
  const configPath = userConfigFile(account.home);
  const dir = path.dirname(configPath);
  const keyPath = path.join(dir, OIDC_KEY_FILE);
  const text = hookConfigFor(args, answer, keyPath);
  // The hook's own parser decides: never write a config the hook would refuse.
  const check = parseHookConfig(text, { source: 'user', account, path: configPath, allowHttp: deps.allowHttpLoopback === true });
  if (!check.ok) return { ok: false, error: `the config would not load: ${check.reason}` };
  try {
    deps.writePrivate(dir, keyPath, privateKeyPem);
    deps.writePrivate(dir, configPath, text);
  } catch (err) {
    return { ok: false, error: `could not write ${dir}: ${(err as Error).message}` };
  }
  return { ok: true, configPath, keyPath };
}

/** Atomic 0600 write in a 0700 directory: a temporary file opened exclusively, fsynced, renamed over the target. A symlinked target or directory is refused. */
export function writePrivateFile(dir: string, file: string, content: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const d = lstatSync(dir);
  if (d.isSymbolicLink() || !d.isDirectory()) throw new Error(`${dir} is not a directory`);
  chmodSync(dir, 0o700);
  try {
    if (lstatSync(file).isSymbolicLink()) throw new Error(`${file} is a symlink`);
  } catch (err) {
    if ((err as { code?: string }).code !== 'ENOENT') throw err;
  }
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${Date.now()}.tmp`);
  const fd = openSync(tmp, 'wx', 0o600);
  try {
    writeSync(fd, content);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    chmodSync(tmp, 0o600);
    renameSync(tmp, file);
  } catch (err) {
    try { unlinkSync(tmp); } catch { /* already gone */ }
    throw err;
  }
}

/** The dispatcher's entry: `governagents oidc-exchange …`. */
export async function oidcExchangeMain(argv: string[], deps: Partial<OidcExchangeDeps> = {}): Promise<number> {
  const result = await oidcExchange(argv, {
    // Only the runner's two variables are read; GITHUB_ID_TOKEN_ENV is the whole list.
    env: (name) => process.env[name],
    fetch: async (url, init) => {
      const res = await fetch(url, { method: init.method, headers: init.headers, body: init.body, redirect: 'error' });
      return { ok: res.ok, status: res.status, json: () => res.json() };
    },
    account: () => currentAccount(),
    writePrivate: (_dir, file, content) => writePrivateFile(path.dirname(file), file, content),
    write: (l) => process.stdout.write(`${l}\n`),
    warn: (l) => process.stderr.write(`${l}\n`),
    ...deps,
  });
  return result.code;
}
