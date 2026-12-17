/**
 * The CLI-token HTTP client.
 *
 * Talks to the tenant API (`<apiBase>/t/<slug>/api/v1`) with the stored `swyc_` access token:
 *
 *   - **apiBase and the pinned host.** Requests go only to the login's `apiBase` (the origin the
 *     device login named for the tenant, its region when pinned). It must be https (plain http
 *     only to loopback, or with `allowInsecure`), and when the install pinned a host
 *     (`pinnedHost`, fixed by `init` in `~/.swayantra/config.json`) the origin's host must be it,
 *     so a login cannot be pointed at another server. A refresh answer that names another
 *     `apiBase` is taken only under the same rules.
 *   - **Refresh.** An access token within a minute of expiry is refreshed first, and a 401
 *     `token-expired` is refreshed once and retried. Refreshes are serialized: within this process
 *     (one in flight), and across processes by a lock file next to the login
 *     (`~/.swayantra/refresh.lock`, taken over only when its owner is gone, `fileRefreshLock`).
 *     After taking the lock the client re-reads the store, so a
 *     login another `swayantra` process already rotated is used, not refreshed again: the server
 *     treats a replaced refresh token presented again as theft and revokes the login.
 *   - **Sign in again.** A refused refresh (`invalid_grant`), a revoked or unknown token, or a
 *     user who is no longer active raises `CliLoginRequiredError`.
 *
 * Open source (`packages/cli`): HTTP only, no tenant or database code.
 */
import { closeSync, mkdirSync, openSync, readFileSync, statSync, unlinkSync, writeSync } from 'node:fs';
import * as path from 'node:path';
import { deviceBaseUrl } from '../login/device';
import type { CredentialStore, StoredCliLogin } from '../credentials/store';

export const REFRESH_PATH = '/cli/token/refresh';
export const SESSION_REVOKE_PATH = '/cli/session/revoke';
/** Refresh this long before the access token expires. */
export const REFRESH_SKEW_MS = 60_000;
const REQUEST_TIMEOUT_MS = 30_000;
/**
 * A refresh lock younger than this is never taken over: the refresh request's own timeout plus a
 * minute for the store write after it. Taking over a lock whose owner is still rotating would
 * present the refresh token it is replacing, which the server treats as theft (it revokes the login
 * and appends `cli.token.reuse_detected`).
 */
export const REFRESH_LOCK_STALE_MS = REQUEST_TIMEOUT_MS + 60_000;
/** A lock this old is taken over even when its pid is alive: that pid was reused, or its holder hung. */
export const REFRESH_LOCK_MAX_HOLD_MS = 10 * 60_000;

/** The login is missing or no longer valid: run `governagents init` (a new device login). */
export class CliLoginRequiredError extends Error {
  constructor(message: string, readonly reason: 'not-logged-in' | 'refresh-refused' | 'token-refused') {
    super(message);
  }
}

export class CliApiError extends Error {
  constructor(message: string, readonly status: number, readonly body: unknown) {
    super(message);
  }
}

/** Serializes refreshes across processes. */
export interface RefreshLock {
  withLock<T>(fn: () => Promise<T>): Promise<T>;
}

export const noRefreshLock: RefreshLock = { withLock: (fn) => fn() };

/** True while a process with this pid exists (`EPERM`: it exists, as another user). */
export function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/** The owner's pid from a lock file's `<pid>:<random>` contents, or null. */
function lockOwnerPid(contents: string): number | null {
  const m = /^(\d+):/.exec(contents);
  const pid = m ? Number(m[1]) : NaN;
  return Number.isSafeInteger(pid) && pid > 0 ? pid : null;
}

function readLock(file: string): { contents: string; mtimeMs: number } | null {
  try {
    return { mtimeMs: statSync(file).mtimeMs, contents: readFileSync(file, 'utf8') };
  } catch {
    return null; // released meanwhile
  }
}

/**
 * Remove an abandoned lock unless it changed since it was judged (another waiter took it over).
 * True when it is worth trying to take the lock again at once: removed, gone or changed.
 */
function removeIfUnchanged(file: string, judged: { contents: string; mtimeMs: number }): boolean {
  const again = readLock(file);
  if (!again || again.contents !== judged.contents || again.mtimeMs !== judged.mtimeMs) return true;
  try {
    unlinkSync(file);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT';
  }
}

/**
 * A lock file (`O_EXCL`), polled every 100 ms up to `timeoutMs`. The file holds the owner's pid;
 * only the owner removes it. Another process takes it over only when it is older than `staleMs`
 * (default `REFRESH_LOCK_STALE_MS`, longer than a refresh can take) and its owner is gone: no pid
 * in it, a pid that is not running, or older than `maxHoldMs` (default `REFRESH_LOCK_MAX_HOLD_MS`,
 * for a reused pid or a hung holder). It re-reads the file just before removing it, so a lock
 * another waiter took over meanwhile is left alone.
 */
export function fileRefreshLock(file: string, opts: { timeoutMs?: number; staleMs?: number; maxHoldMs?: number; isProcessAlive?: (pid: number) => boolean; sleep?: (ms: number) => Promise<void>; now?: () => number } = {}): RefreshLock {
  const timeoutMs = opts.timeoutMs ?? 15_000;
  const staleMs = opts.staleMs ?? REFRESH_LOCK_STALE_MS;
  const maxHoldMs = Math.max(opts.maxHoldMs ?? REFRESH_LOCK_MAX_HOLD_MS, staleMs);
  const isAlive = opts.isProcessAlive ?? processAlive;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const now = opts.now ?? Date.now;
  /** Whether a held lock may be taken over now. */
  const abandoned = (lock: { contents: string; mtimeMs: number }): boolean => {
    const age = now() - lock.mtimeMs;
    if (age <= staleMs) return false;
    const pid = lockOwnerPid(lock.contents);
    return pid === null || age > maxHoldMs || !isAlive(pid);
  };
  const token = `${process.pid}:${Math.random().toString(36).slice(2)}`;
  return {
    async withLock(fn) {
      mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      const deadline = now() + timeoutMs;
      for (;;) {
        try {
          const fd = openSync(file, 'wx', 0o600);
          try { writeSync(fd, token); } finally { closeSync(fd); }
          break;
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
          const held = readLock(file);
          if (!held) continue; // released meanwhile
          if (abandoned(held) && removeIfUnchanged(file, held)) continue;
          if (now() >= deadline) throw new Error(`another governagents process is refreshing the login (${file}); try again`);
          await sleep(100);
        }
      }
      try {
        return await fn();
      } finally {
        try {
          if (readFileSync(file, 'utf8') === token) unlinkSync(file);
        } catch {
          // already gone
        }
      }
    },
  };
}

export interface CliApiClientOptions {
  store: CredentialStore;
  /** The host the install is pinned to (`URL.host` form). Null or absent: no pin. */
  pinnedHost?: string | null;
  /** Allow plain http to a host that is not loopback (development only). */
  allowInsecure?: boolean;
  fetchImpl?: typeof fetch;
  now?: () => number;
  /** Default: `noRefreshLock`. The commands pass `fileRefreshLock(~/.swayantra/refresh.lock)`. */
  lock?: RefreshLock;
}

type Json = Record<string, unknown>;

async function readJson(res: Response): Promise<Json> {
  const text = await res.text();
  try {
    const v: unknown = text ? JSON.parse(text) : {};
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : {};
  } catch {
    return {};
  }
}

const LOGIN_REQUIRED_ERRORS = new Set(['invalid-token', 'token-revoked', 'user-inactive', 'user-suspended', 'cli-token-required']);

export class CliApiClient {
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly lock: RefreshLock;
  private refreshing: Promise<StoredCliLogin> | null = null;

  constructor(private readonly opts: CliApiClientOptions) {
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.now = opts.now ?? Date.now;
    this.lock = opts.lock ?? noRefreshLock;
  }

  /** The stored login, or `CliLoginRequiredError`. */
  async login(): Promise<StoredCliLogin> {
    const login = await this.opts.store.read();
    if (!login) throw new CliLoginRequiredError('Not signed in. Run `governagents init` to sign in.', 'not-logged-in');
    return login;
  }

  /** The origin a login's requests go to, after the https and pinned-host checks; throws otherwise. */
  origin(login: Pick<StoredCliLogin, 'apiBase'>): string {
    const origin = deviceBaseUrl(login.apiBase, this.opts.allowInsecure ?? false);
    if (!origin) throw new CliApiError(`refusing to send the CLI login to ${login.apiBase}: it must be https (plain http only to localhost)`, 0, null);
    const pinned = this.opts.pinnedHost?.trim().toLowerCase();
    if (pinned && new URL(origin).host.toLowerCase() !== pinned) throw new CliApiError(`refusing to send the CLI login to ${origin}: this install is pinned to ${pinned}`, 0, null);
    return origin;
  }

  /** `<apiBase>/t/<slug>/api/v1`. */
  base(login: StoredCliLogin): string {
    return `${this.origin(login)}/t/${encodeURIComponent(login.tenant.slug)}/api/v1`;
  }

  private expiresSoon(login: StoredCliLogin): boolean {
    const at = Date.parse(login.accessExpiresAt);
    return !Number.isFinite(at) || at - this.now() <= REFRESH_SKEW_MS;
  }

  private send(login: StoredCliLogin, method: string, apiPath: string, body: unknown): Promise<Response> {
    return this.fetchImpl(`${this.base(login)}${apiPath}`, {
      method,
      headers: { authorization: `Bearer ${login.accessToken}`, accept: 'application/json', ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  }

  /** One authenticated request to a CLI route (`apiPath` below `/t/<slug>/api/v1`). */
  async request<T = Json>(method: string, apiPath: string, body?: unknown): Promise<T> {
    let login = await this.login();
    if (this.expiresSoon(login)) login = await this.refresh(login);
    let res = await this.send(login, method, apiPath, body);
    let json = await readJson(res);
    if (res.status === 401 && json.error === 'token-expired') {
      login = await this.refresh(login);
      res = await this.send(login, method, apiPath, body);
      json = await readJson(res);
    }
    if ((res.status === 401 || res.status === 403) && typeof json.error === 'string' && LOGIN_REQUIRED_ERRORS.has(json.error)) {
      throw new CliLoginRequiredError(`${typeof json.detail === 'string' ? json.detail : 'The CLI login is no longer valid.'} Run \`governagents init\` to sign in again.`, 'token-refused');
    }
    if (!res.ok) throw new CliApiError(`${method} ${apiPath} → HTTP ${res.status}${typeof json.detail === 'string' ? `: ${json.detail}` : typeof json.error === 'string' ? `: ${json.error}` : ''}`, res.status, json);
    return json as T;
  }

  /**
   * Rotate the login's tokens and store the new ones. One refresh at a time; `stale` is the login
   * the caller holds, so a login some other process already rotated is returned as it is.
   */
  refresh(stale: StoredCliLogin): Promise<StoredCliLogin> {
    this.refreshing ??= this.lock
      .withLock(async () => {
        const current = (await this.opts.store.read()) ?? stale;
        if (current.refreshToken !== stale.refreshToken && !this.expiresSoon(current)) return current;
        const res = await this.fetchImpl(`${this.base(current)}${REFRESH_PATH}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', accept: 'application/json' },
          body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: current.refreshToken }),
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });
        const json = await readJson(res);
        if (res.status === 400 && json.error === 'invalid_grant') {
          throw new CliLoginRequiredError(`The CLI login can no longer be refreshed (${typeof json.error_description === 'string' ? json.error_description : 'invalid_grant'}).`, 'refresh-refused');
        }
        if (!res.ok || typeof json.access_token !== 'string' || typeof json.refresh_token !== 'string' || typeof json.expires_in !== 'number') {
          throw new CliApiError(`token refresh failed (HTTP ${res.status}${typeof json.error === 'string' ? `: ${json.error}` : ''})`, res.status, json);
        }
        let apiBase = current.apiBase;
        if (typeof json.apiBase === 'string' && json.apiBase !== current.apiBase) {
          try {
            apiBase = this.origin({ apiBase: json.apiBase });
          } catch {
            apiBase = current.apiBase; // not https, or not the pinned host: keep the origin we have
          }
        }
        const next: StoredCliLogin = {
          ...current,
          accessToken: json.access_token,
          refreshToken: json.refresh_token,
          accessExpiresAt: new Date(this.now() + json.expires_in * 1000).toISOString(),
          apiBase,
          savedAt: new Date(this.now()).toISOString(),
        };
        await this.opts.store.write(next);
        return next;
      })
      .finally(() => {
        this.refreshing = null;
      });
    return this.refreshing;
  }

  /**
   * `POST /cli/session/revoke` for `logout`. `revoked: false` when the server no longer knew the
   * login (already revoked or expired), which leaves nothing to revoke.
   */
  async revokeSession(): Promise<{ revoked: boolean }> {
    try {
      await this.request('POST', SESSION_REVOKE_PATH, {});
      return { revoked: true };
    } catch (err) {
      if (err instanceof CliLoginRequiredError && err.reason !== 'not-logged-in') return { revoked: false };
      throw err;
    }
  }
}
