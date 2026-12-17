/**
 * Device login (RFC 8628).
 *
 * `deviceLogin({ baseUrl, interactive })` asks `POST <baseUrl>/api/v1/cli/device/code` for a
 * code, shows the user code and the verification URI, and polls
 * `POST <baseUrl>/api/v1/cli/device/token` at the server's interval until the login is
 * approved, denied or the code expires. It honours `slow_down` (the interval grows by 5 s)
 * and stops at the code's expiry. There is no `verification_uri_complete`: the user always
 * types the code on the `/device` page. A `region_mismatch` answer (the workspace is pinned to
 * another region) carrying an `apiBase` moves the polling to that origin once, with the same
 * device code; https only, or loopback. The same rule holds for every URL the server hands
 * back: the `verification_uri` the user is told to open, and the `apiBase` the tokens will be
 * sent to, must be https (or loopback, or plain http with `allowInsecure`).
 *
 *   - interactive: the code and URI go to `write` (stdout), progress to `status` (stderr);
 *   - non-interactive (`--non-interactive`): exactly one JSON line
 *     `{verification_uri, user_code, next_step}` on `write`, then it keeps polling.
 *
 * It returns the tokens and never prints them; `init` and key rotation store
 * them (the keychain). `--token` for CI is handled. This module is open source
 * (`packages/cli`): it talks to the API over HTTP only and imports no tenant or DB code.
 */
import * as os from 'node:os';

export const DEVICE_CODE_PATH = '/api/v1/cli/device/code';
export const DEVICE_TOKEN_PATH = '/api/v1/cli/device/token';
export const DEVICE_CODE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';
/** RFC 8628 §3.5. */
export const SLOW_DOWN_STEP_S = 5;
/** Transient failures (network, 5xx) tolerated in a row before giving up. */
export const MAX_CONSECUTIVE_FAILURES = 5;
const REQUEST_TIMEOUT_MS = 15_000;
const USER_CODE_RE = /^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/;

export const NON_INTERACTIVE_NEXT_STEP =
  'Open verification_uri in a browser, sign in, and enter user_code. This command keeps polling until the login is approved, denied, or the code expires.';

export interface DeviceClientInfo {
  clientVersion: string;
  hostname: string;
  os: string;
  arch: string;
}

export interface DeviceTokens {
  accessToken: string;
  refreshToken: string;
  tokenType: 'Bearer';
  /** Seconds until the access token expires. */
  expiresIn: number;
  /** The workspace the login is in; `name` is null from a server that does not send it. */
  tenant: { slug: string; name: string | null };
  /**
   * Who approved the login (the account it belongs to), or null from a server that does not
   * send it. `init` shows "Signed in as <email> in <workspace>" and asks to confirm, so a
   * login approved by someone else, or into a look-alike workspace, is noticed.
   */
  user: { email: string } | null;
  /** The origin this tenant's CLI talks to (its region, when pinned). */
  apiBase: string;
}

export type DeviceLoginError =
  | 'access_denied'
  | 'expired_token'
  | 'invalid_grant'
  | 'region_mismatch'
  | 'insecure_base_url'
  | 'bad_response'
  | 'server_error'
  | 'network_error'
  | 'aborted';

export type DeviceLoginResult = { ok: true; tokens: DeviceTokens } | { ok: false; error: DeviceLoginError; message: string };

export interface DeviceLoginOptions {
  /** The Govern Agents origin, e.g. https://app.example.com. */
  baseUrl: string;
  interactive: boolean;
  /** What the device reports; shown on the approval page as "reported by the device". */
  client?: Partial<DeviceClientInfo>;
  /** Allow plain http to a host that is not loopback (development only). */
  allowInsecure?: boolean;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  /** stdout: the code and URI, or the one JSON line in non-interactive mode. */
  write?: (line: string) => void;
  /** stderr: progress (interactive mode only). */
  status?: (line: string) => void;
  signal?: AbortSignal;
}

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

function failure(error: DeviceLoginError, message: string): DeviceLoginResult {
  return { ok: false, error, message };
}

/** The base URL as an origin, refusing plain http except to loopback (or with allowInsecure). */
export function deviceBaseUrl(baseUrl: string, allowInsecure = false): string | null {
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch {
    return null;
  }
  if (url.protocol === 'https:') return url.origin;
  if (url.protocol === 'http:' && (allowInsecure || LOOPBACK.has(url.hostname))) return url.origin;
  return null;
}

export function defaultClientInfo(): DeviceClientInfo {
  return { clientVersion: 'unknown', hostname: os.hostname(), os: process.platform, arch: process.arch };
}

interface CodeResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  expires_in: number;
  interval: number;
}

function parseCodeResponse(body: unknown, allowInsecure: boolean): CodeResponse | null {
  const b = body as Partial<CodeResponse> | null;
  if (!b || typeof b !== 'object') return null;
  if (typeof b.device_code !== 'string' || !b.device_code) return null;
  if (typeof b.user_code !== 'string' || !USER_CODE_RE.test(b.user_code)) return null;
  // The user is told to open this URL and sign in there: https only (or loopback, or the opt-in).
  if (typeof b.verification_uri !== 'string' || deviceBaseUrl(b.verification_uri, allowInsecure) === null) return null;
  if (typeof b.expires_in !== 'number' || !(b.expires_in > 0)) return null;
  const interval = typeof b.interval === 'number' && b.interval > 0 ? b.interval : 5;
  return { device_code: b.device_code, user_code: b.user_code, verification_uri: b.verification_uri, expires_in: b.expires_in, interval };
}

function parseTokens(body: unknown, allowInsecure: boolean): DeviceTokens | null {
  const b = body as { access_token?: unknown; refresh_token?: unknown; token_type?: unknown; expires_in?: unknown; tenant?: { slug?: unknown; name?: unknown }; user?: { email?: unknown }; apiBase?: unknown } | null;
  if (!b || typeof b !== 'object') return null;
  if (typeof b.access_token !== 'string' || !b.access_token || typeof b.refresh_token !== 'string' || !b.refresh_token) return null;
  if (typeof b.token_type !== 'string' || b.token_type.toLowerCase() !== 'bearer') return null;
  if (typeof b.expires_in !== 'number' || !(b.expires_in > 0)) return null;
  if (!b.tenant || typeof b.tenant.slug !== 'string' || !b.tenant.slug) return null;
  // The CLI sends its bearer and refresh tokens to apiBase: https only (or loopback, or the opt-in).
  const apiBase = typeof b.apiBase === 'string' ? deviceBaseUrl(b.apiBase, allowInsecure) : null;
  if (apiBase === null) return null;
  const tenantName = typeof b.tenant.name === 'string' && b.tenant.name ? b.tenant.name : null;
  const userEmail = b.user && typeof b.user === 'object' && typeof b.user.email === 'string' && b.user.email ? b.user.email : null;
  return { accessToken: b.access_token, refreshToken: b.refresh_token, tokenType: 'Bearer', expiresIn: b.expires_in, tenant: { slug: b.tenant.slug, name: tenantName }, user: userEmail ? { email: userEmail } : null, apiBase };
}

async function readJson(res: Response): Promise<unknown> {
  const text = await res.text();
  try {
    return text ? JSON.parse(text) : null;
  } catch {
    return null;
  }
}

/** Run the device flow; resolves when approved, denied, expired, or after repeated server failures. */
export async function deviceLogin(opts: DeviceLoginOptions): Promise<DeviceLoginResult> {
  const doFetch = opts.fetchImpl ?? fetch;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const now = opts.now ?? Date.now;
  const write = opts.write ?? ((line: string) => process.stdout.write(`${line}\n`));
  const status = opts.status ?? ((line: string) => process.stderr.write(`${line}\n`));
  let base = deviceBaseUrl(opts.baseUrl, opts.allowInsecure);
  if (!base) return failure('insecure_base_url', `refusing ${opts.baseUrl}: the Govern Agents URL must be https (plain http only to localhost)`);
  const client = { ...defaultClientInfo(), ...opts.client };
  const signal = () => (opts.signal ? AbortSignal.any([opts.signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]) : AbortSignal.timeout(REQUEST_TIMEOUT_MS));

  let codeRes: Response;
  try {
    codeRes = await doFetch(`${base}${DEVICE_CODE_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ client_version: client.clientVersion, hostname: client.hostname, os: client.os, arch: client.arch }),
      signal: signal(),
    });
  } catch (err) {
    if (opts.signal?.aborted) return failure('aborted', 'login cancelled');
    return failure('network_error', `could not reach ${base}: ${(err as Error).message}`);
  }
  const codeBody = await readJson(codeRes);
  if (!codeRes.ok) return failure('server_error', `the server refused the login request (HTTP ${codeRes.status}${(codeBody as { error?: string } | null)?.error ? `: ${(codeBody as { error: string }).error}` : ''})`);
  const allowInsecure = opts.allowInsecure ?? false;
  const code = parseCodeResponse(codeBody, allowInsecure);
  if (!code) return failure('bad_response', 'the server answered the login request with an unexpected body');

  const deadline = now() + code.expires_in * 1000;
  if (opts.interactive) {
    write(`To sign in, open ${code.verification_uri} and enter the code:`);
    write('');
    write(`    ${code.user_code}`);
    write('');
    status(`Waiting for approval (the code expires in ${Math.round(code.expires_in / 60)} minutes)...`);
  } else {
    write(JSON.stringify({ verification_uri: code.verification_uri, user_code: code.user_code, next_step: NON_INTERACTIVE_NEXT_STEP }));
  }

  let interval = code.interval;
  let failures = 0;
  let movedRegion = false;
  for (;;) {
    if (opts.signal?.aborted) return failure('aborted', 'login cancelled');
    const wait = Math.min(interval * 1000, Math.max(0, deadline - now()));
    await sleep(wait);
    if (opts.signal?.aborted) return failure('aborted', 'login cancelled');
    if (now() >= deadline) return failure('expired_token', 'the code expired before it was approved; run the command again');

    let res: Response;
    try {
      res = await doFetch(`${base}${DEVICE_TOKEN_PATH}`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
        body: new URLSearchParams({ grant_type: DEVICE_CODE_GRANT_TYPE, device_code: code.device_code }).toString(),
        signal: signal(),
      });
    } catch (err) {
      if (opts.signal?.aborted) return failure('aborted', 'login cancelled');
      if (++failures >= MAX_CONSECUTIVE_FAILURES) return failure('network_error', `could not reach ${base}: ${(err as Error).message}`);
      continue;
    }
    const body = await readJson(res);
    if (res.ok) {
      const tokens = parseTokens(body, allowInsecure);
      return tokens ? { ok: true, tokens } : failure('bad_response', 'the server answered the token request with an unexpected body');
    }
    const error = (body as { error?: unknown } | null)?.error;
    if (res.status === 400 && error === 'authorization_pending') { failures = 0; continue; }
    if ((res.status === 400 && error === 'slow_down') || res.status === 429) {
      failures = 0;
      const told = (body as { interval?: unknown } | null)?.interval;
      interval = typeof told === 'number' && told > interval ? told : interval + SLOW_DOWN_STEP_S;
      continue;
    }
    if (res.status === 400 && error === 'region_mismatch') {
      const regional = deviceBaseUrl(String((body as { apiBase?: unknown } | null)?.apiBase ?? ''), allowInsecure);
      if (!movedRegion && regional && regional !== base) {
        movedRegion = true;
        base = regional;
        if (opts.interactive) status(`This workspace is served from ${regional}; continuing there.`);
        continue;
      }
      return failure('region_mismatch', "this workspace is served from another region and the server named no origin for it; run the command again with that region's URL");
    }
    if (res.status === 400 && error === 'access_denied') return failure('access_denied', 'the login was denied');
    if (res.status === 400 && error === 'expired_token') return failure('expired_token', 'the code expired before it was approved; run the command again');
    if (res.status === 400 && error === 'invalid_grant') return failure('invalid_grant', 'the code is unknown or was already used; run the command again');
    if (res.status >= 500) {
      if (++failures >= MAX_CONSECUTIVE_FAILURES) return failure('server_error', `the server kept failing (HTTP ${res.status})`);
      continue;
    }
    return failure('server_error', `the server refused the token request (HTTP ${res.status}${typeof error === 'string' ? `: ${error}` : ''})`);
  }
}
