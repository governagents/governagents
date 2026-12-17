import { readFileSync } from 'node:fs';
import { rootCertificates } from 'node:tls';
import { HEADER_KEY_ID, signedHeaders } from '@governagents/agent-identity';
import { isLeaseNonce } from '@governagents/connectors/hooks';
import { parseHttpHelperArgs } from '@governagents/policy/commands';
import { currentAccount, loadHookConfig, loadHookConfigWindows, readAgentKey, type ConfigResult, type HookConfig, type KeyResult } from '../hook/config';
import { loadHostPlatform } from '../platform/host';
import { hookFetch, type HookFetch } from '../hook/http-client';
import { oneLine } from '../hook/transport';
import { CLI_LIMIT_SETTINGS, loadCliLimits, type CliReplyLimits } from '../cli-limits';

/** The built-in default of `operatingLimits.cliHttpRequestMaxBytes`; the value in force comes from `loadCliLimits`. */
const MAX_BODY_BYTES = 5 * 1024 * 1024;
export const HTTP_NO_LEASE = 'no Govern Agents lease for this command; run it through your coding agent so it can be checked, or ask an admin';

export interface HttpMainDeps {
  nonce(): string | undefined;
  loadConfig(): ConfigResult;
  readKey(path: string): KeyResult;
  readBody(input: string, maxBytes?: number): Promise<Uint8Array>;
  fetch?: HookFetch;
  /** The body and reply sizes; default: the kept `~/.swayantra/limits.json`, else today's values. */
  limits?(config: HookConfig): CliReplyLimits;
  stdout(body: Uint8Array): void;
  stderr(message: string): void;
}

const tooLarge = (max: number) => new Error(`request body too large (more than ${max} bytes, the ${CLI_LIMIT_SETTINGS.httpRequestMaxBytes} setting; a super admin can raise it)`);

async function readBody(input: string, maxBytes: number = MAX_BODY_BYTES): Promise<Uint8Array> {
  if (input !== '-') {
    const file = Bun.file(input.slice(1));
    if (file.size > maxBytes) throw tooLarge(maxBytes);
    return new Uint8Array(await file.arrayBuffer());
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const bytes = Buffer.from(chunk);
    size += bytes.length;
    if (size > maxBytes) throw tooLarge(maxBytes);
    chunks.push(bytes);
  }
  return Buffer.concat(chunks);
}

const realDeps = (): HttpMainDeps => ({
  nonce: () => process.env.SWAYANTRA_LEASE,
  loadConfig: () => { const account = currentAccount(); return account.ok ? loadHookConfig(account.account) : account; },
  readKey: readAgentKey,
  readBody,
  stdout: (body) => { process.stdout.write(body); },
  stderr: (message) => { process.stderr.write(`governagents http: ${message}\n`); },
});

const object = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value);

/**
 * On Windows the account and its configuration come from the platform layer (`loadHookConfigWindows`:
 * the profile from the account, the trusted machine config); the rest is as on macOS and Linux.
 */
async function windowsDeps(): Promise<HttpMainDeps> {
  const base = realDeps();
  const host = await loadHostPlatform('win32');
  const win = host.ok ? host.platform : null;
  const reason = host.ok ? 'the Windows platform layer did not load' : host.reason.replace(/^(?:governagents|swayantra) hook: /, '');
  return {
    ...base,
    nonce: () => Object.entries(process.env).find(([k]) => k.toUpperCase() === 'SWAYANTRA_LEASE')?.[1],
    loadConfig: () => (win ? loadHookConfigWindows(win) : { ok: false, reason }),
  };
}

export async function httpMain(argv: string[], given?: HttpMainDeps): Promise<number> {
  const deps = given ?? (process.platform === 'win32' ? await windowsDeps() : realDeps());
  let args;
  try { args = parseHttpHelperArgs(argv); }
  catch (error) { deps.stderr(error instanceof Error ? error.message : 'invalid arguments'); return 2; }
  const nonce = deps.nonce();
  if (!isLeaseNonce(nonce)) { deps.stderr(HTTP_NO_LEASE); return 1; }
  // The provider identity belongs only to the control plane. Custom non-credential headers still work.
  if (Object.keys(args.headers).some((h) => ['authorization', 'proxy-authorization', 'x-api-key', 'project-access-token'].includes(h))) {
    deps.stderr('provider credentials must not be supplied; the control plane injects them'); return 2;
  }
  const loaded = deps.loadConfig();
  if (!loaded.ok) { deps.stderr(loaded.reason); return 1; }
  const config = loaded.config;
  const key = deps.readKey(config.keyPath);
  if (!key.ok) { deps.stderr(key.reason); return 1; }
  const limits = deps.limits ? deps.limits(config) : loadCliLimits(config.stateDir);
  let bytes: Uint8Array | null = null;
  let ca: string[] = [];
  try {
    if (args.data !== null) bytes = await deps.readBody(args.data, limits.httpRequestMaxBytes);
    if (bytes && bytes.length > limits.httpRequestMaxBytes) throw tooLarge(limits.httpRequestMaxBytes);
    if (config.caFile) {
      ca = readFileSync(config.caFile, 'utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
      if (!ca.length) throw new Error('configured CA file contains no PEM certificate');
    }
  } catch (error) { deps.stderr(`could not read request input: ${oneLine(error instanceof Error ? error.message : '')}`); return 1; }
  const path = `/t/${config.tenant}/egress`;
  const body = JSON.stringify({ method: args.method, url: args.url, headers: args.headers, ...(bytes !== null ? { body: Buffer.from(bytes).toString('base64'), bodyEncoding: 'base64' } : {}), leaseNonce: nonce, leaseArgv: ['swayantra', 'http', ...argv] });
  try {
    const headers = signedHeaders({ agentId: config.agentId, method: 'POST', path, body, privateKeyPem: key.pem });
    const reply = await (deps.fetch ?? hookFetch(config.proxy, { maxBodyBytes: limits.httpReplyMaxBytes }))(`${config.origin}${path}`, {
      method: 'POST', body, headers: { ...headers, ...(config.keyId ? { [HEADER_KEY_ID]: config.keyId } : {}), 'content-type': 'application/json', accept: 'application/json' },
      redirect: 'manual', signal: AbortSignal.timeout(45_000),
      ...(config.origin.startsWith('https:') ? { tls: { rejectUnauthorized: true, ca: [...rootCertificates, ...ca] } } : {}),
    });
    const result: unknown = JSON.parse(await reply.text());
    if (reply.status !== 200 || !object(result) || !object(result.response)) {
      const message = object(result) && typeof result.message === 'string' ? result.message : `control plane refused HTTP ${reply.status}`;
      deps.stderr(oneLine(message.split(nonce).join('[redacted]')));
      return 1;
    }
    const response = result.response;
    if (typeof response.body !== 'string' || !['utf8', 'base64'].includes(String(response.bodyEncoding)) ||     typeof response.status !== 'number' || !Number.isInteger(response.status) || response.status < 100 || response.status > 599) throw new Error('invalid egress response');
    if (response.bodyEncoding === 'base64' && !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(response.body)) throw new Error('invalid base64 response');
    deps.stdout(Buffer.from(response.body, response.bodyEncoding === 'base64' ? 'base64' : 'utf8'));
    if (response.truncated) { deps.stderr('upstream response was truncated'); return 1; }
    if (response.status >= 400) { deps.stderr(`upstream answered HTTP ${response.status}`); return 1; }
    return 0;
  } catch {
    deps.stderr('control-plane exchange failed or returned an invalid response; the request was not retried');
    return 1;
  }
}
