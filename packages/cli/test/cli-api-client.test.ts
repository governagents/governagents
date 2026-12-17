/**
 * The CLI-token HTTP client and `governagents logout` (`src/api/client.ts`, `src/commands/logout.ts`), against a fake tenant API on 127.0.0.1:
 *
 *   - requests carry the access token to `<apiBase>/t/<slug>/api/v1`; an access token about to
 *     expire is refreshed first; a 401 `token-expired` is refreshed once and retried; the new
 *     tokens are stored;
 *   - refreshes are serialized (one in flight for concurrent requests; across processes through
 *     the lock file, and a login another process already rotated is used, not refreshed again);
 *   - a refused refresh (`invalid_grant`) or a revoked token asks for a new sign-in;
 *   - `apiBase` must be https (or loopback) and on the pinned host, and a refresh answer naming
 *     another origin is taken only under the same rules;
 *   - `logout` revokes on the server and deletes the login everywhere; with the server
 *     unreachable it still deletes locally, and exits 1 with the console path.
 * Every token here is obviously fake.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { CliApiClient, CliApiError, CliLoginRequiredError, fileRefreshLock, processAlive, REFRESH_LOCK_MAX_HOLD_MS, REFRESH_LOCK_STALE_MS } from '../src/api/client';
import { logout } from '../src/commands/logout';
import type { CredentialStore, StoredCliLogin } from '../src/credentials/store';

const NOW = Date.parse('2026-10-16T10:00:00Z');

class MemoryStore implements CredentialStore {
  readonly backend = 'file' as const;
  readonly isolation = 'none' as const;
  writes = 0;
  constructor(public login: StoredCliLogin | null) {}
  async read() { return this.login ? { ...this.login } : null; }
  async write(login: StoredCliLogin) { this.writes++; this.login = { ...login }; }
  async delete() { const had = this.login !== null; this.login = null; return had; }
}

interface Seen { method: string; path: string; authorization: string | null; body: string }
let server: ReturnType<typeof Bun.serve> | null = null;
afterEach(() => { server?.stop(true); server = null; });

/**
 * A fake tenant API: `tokens` holds the current access and refresh token; `/cli/token/refresh`
 * rotates them (a replaced refresh token presented again is invalid_grant); other routes answer
 * 200 for the current access token, 401 token-expired for `expiredAccess`, else 401 invalid-token.
 */
function fakeApi(opts: { refreshStatus?: number; apiBase?: (origin: string) => string; refreshDelayMs?: number } = {}) {
  const seen: Seen[] = [];
  const state = { access: 'swyc_access0', refresh: 'swyc_refresh0', n: 0, expiredAccess: new Set<string>(), revokedSessions: 0 };
  server = Bun.serve({
    hostname: '127.0.0.1',
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      const body = await req.text();
      seen.push({ method: req.method, path: url.pathname, authorization: req.headers.get('authorization'), body });
      if (url.pathname === '/t/acme/api/v1/cli/token/refresh') {
        if (opts.refreshDelayMs) await Bun.sleep(opts.refreshDelayMs);
        if (opts.refreshStatus) return Response.json({ error: 'server_error' }, { status: opts.refreshStatus });
        const { refresh_token: rt, grant_type: gt } = JSON.parse(body) as { refresh_token: string; grant_type: string };
        if (gt !== 'refresh_token' || rt !== state.refresh) return Response.json({ error: 'invalid_grant', error_description: 'the refresh token is unknown, expired or revoked' }, { status: 400 });
        state.n++;
        state.access = `swyc_access${state.n}`;
        state.refresh = `swyc_refresh${state.n}`;
        return Response.json({ access_token: state.access, refresh_token: state.refresh, token_type: 'Bearer', expires_in: 3600, scope: 'cli.agents.register', apiBase: opts.apiBase ? opts.apiBase(url.origin) : url.origin });
      }
      const auth = req.headers.get('authorization') ?? '';
      const token = auth.replace(/^Bearer /, '');
      if (state.expiredAccess.has(token)) return Response.json({ error: 'token-expired' }, { status: 401 });
      if (token !== state.access) return Response.json({ error: 'token-revoked', detail: 'This CLI login was revoked.' }, { status: 401 });
      if (url.pathname === '/t/acme/api/v1/cli/session/revoke') { state.revokedSessions++; return Response.json({ revoked: true }); }
      if (url.pathname === '/t/acme/api/v1/cli/fail') return Response.json({ error: 'boom', detail: 'it broke' }, { status: 500 });
      return Response.json({ ok: true, path: url.pathname });
    },
  });
  const origin = `http://127.0.0.1:${server.port}`;
  const login = (over: Partial<StoredCliLogin> = {}): StoredCliLogin => ({ version: 1, accessToken: state.access, refreshToken: state.refresh, accessExpiresAt: new Date(NOW + 3600_000).toISOString(), tenant: { slug: 'acme', name: 'Acme' }, user: { email: 'dev@acme.test' }, apiBase: origin, savedAt: new Date(NOW).toISOString(), ...over });
  return { seen, state, origin, login };
}

describe('CliApiClient', () => {
  it('sends the access token to <apiBase>/t/<slug>/api/v1; a token about to expire is refreshed first and the new one stored', async () => {
    const api = fakeApi();
    const store = new MemoryStore(api.login());
    const client = new CliApiClient({ store, now: () => NOW });
    expect(await client.request<Record<string, unknown>>('GET', '/cli/me')).toEqual({ ok: true, path: '/t/acme/api/v1/cli/me' });
    expect(api.seen[0]).toMatchObject({ method: 'GET', path: '/t/acme/api/v1/cli/me', authorization: 'Bearer swyc_access0' });
    // 30 s before expiry: refresh first (no bearer on the refresh), then the call with the new token.
    const soon = new CliApiClient({ store, now: () => NOW + 3600_000 - 30_000 });
    await soon.request('POST', '/cli/agents', { runtime: 'claude-code' });
    const refresh = api.seen.find((s) => s.path.endsWith('/cli/token/refresh'))!;
    expect(refresh.authorization).toBeNull();
    expect(JSON.parse(refresh.body)).toEqual({ grant_type: 'refresh_token', refresh_token: 'swyc_refresh0' });
    expect(api.seen.at(-1)).toMatchObject({ path: '/t/acme/api/v1/cli/agents', authorization: 'Bearer swyc_access1' });
    expect(store.login).toMatchObject({ accessToken: 'swyc_access1', refreshToken: 'swyc_refresh1', accessExpiresAt: new Date(NOW + 3600_000 - 30_000 + 3600_000).toISOString() });
  });

  it('a 401 token-expired is refreshed once and retried', async () => {
    const api = fakeApi();
    const store = new MemoryStore(api.login());
    api.state.expiredAccess.add('swyc_access0');
    const client = new CliApiClient({ store, now: () => NOW });
    expect(await client.request('GET', '/cli/me')).toMatchObject({ ok: true });
    expect(api.seen.map((s) => s.path)).toEqual(['/t/acme/api/v1/cli/me', '/t/acme/api/v1/cli/token/refresh', '/t/acme/api/v1/cli/me']);
  });

  it('concurrent requests share one refresh', async () => {
    const api = fakeApi({ refreshDelayMs: 50 });
    const store = new MemoryStore(api.login({ accessExpiresAt: new Date(NOW - 1).toISOString() }));
    const client = new CliApiClient({ store, now: () => NOW });
    await Promise.all([client.request('GET', '/cli/me'), client.request('GET', '/cli/me'), client.request('GET', '/cli/me')]);
    expect(api.seen.filter((s) => s.path.endsWith('/cli/token/refresh')).length).toBe(1);
    expect(api.state.n).toBe(1);
  });

  it('across processes: a login another process already rotated is used, not refreshed again (which the server would treat as reuse)', async () => {
    const api = fakeApi();
    const stale = api.login({ accessExpiresAt: new Date(NOW - 1).toISOString() });
    const store = new MemoryStore(stale);
    // "Another process" rotates first and stores the result.
    await new CliApiClient({ store, now: () => NOW }).refresh(stale);
    expect(api.state.n).toBe(1);
    // This process still holds the stale login: it re-reads the store under the lock and uses the fresh one.
    const fresh = await new CliApiClient({ store, now: () => NOW }).refresh(stale);
    expect(fresh.refreshToken).toBe('swyc_refresh1');
    expect(api.state.n).toBe(1);
  });

  it('fileRefreshLock serializes, takes over a stale lock, and removes only its own file', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'swy-lock-'));
    try {
      const file = path.join(dir, 'refresh.lock');
      const order: string[] = [];
      const a = fileRefreshLock(file, { sleep: (ms) => Bun.sleep(ms) });
      const b = fileRefreshLock(file, { sleep: (ms) => Bun.sleep(ms) });
      await Promise.all([
        a.withLock(async () => { order.push('a-start'); await Bun.sleep(150); order.push('a-end'); }),
        Bun.sleep(20).then(() => b.withLock(async () => { order.push('b'); })),
      ]);
      expect(order).toEqual(['a-start', 'a-end', 'b']);
      expect(existsSync(file)).toBe(false);
      // A lock with no pid in it is taken over once it is stale.
      writeFileSync(file, 'dead:process');
      const old = new Date(Date.now() - REFRESH_LOCK_STALE_MS - 30_000);
      utimesSync(file, old, old);
      expect(await fileRefreshLock(file).withLock(async () => 'ran')).toBe('ran');
      // A fresh lock held by someone else times out.
      writeFileSync(file, 'someone:else');
      await expect(fileRefreshLock(file, { timeoutMs: 250 }).withLock(async () => 'never')).rejects.toThrow(/another governagents process/);
      expect(existsSync(file)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fileRefreshLock never takes over a lock whose owner is alive while a refresh can still be running; a dead owner\'s is taken over once stale', async () => {
    expect(REFRESH_LOCK_STALE_MS).toBeGreaterThan(30_000 + 30_000); // the refresh request's timeout, and room for the store write
    expect(processAlive(process.pid)).toBe(true);
    const dir = mkdtempSync(path.join(tmpdir(), 'swy-lock-live-'));
    try {
      const file = path.join(dir, 'refresh.lock');
      // A fake clock: sleeping advances it, so `timeoutMs` passes without waiting.
      const clockAt = (startMs: number) => {
        let t = startMs;
        return { now: () => t, sleep: async (ms: number) => { t += ms; } };
      };
      const lockedAt = Date.now();
      const plant = (contents: string) => {
        writeFileSync(file, contents);
        const at = new Date(lockedAt);
        utimesSync(file, at, at);
      };
      // 31 s into the owner's refresh (just past the request timeout): not taken over, whoever the owner is.
      plant('99999999:mid-refresh');
      await expect(fileRefreshLock(file, { timeoutMs: 1_000, isProcessAlive: () => false, ...clockAt(lockedAt + 31_000) }).withLock(async () => 'never')).rejects.toThrow(/another governagents process/);
      expect(existsSync(file)).toBe(true);
      // Past the stale age, a live owner (this process's pid) still keeps it.
      plant(`${process.pid}:mid-refresh`);
      await expect(fileRefreshLock(file, { timeoutMs: 1_000, ...clockAt(lockedAt + REFRESH_LOCK_STALE_MS + 5_000) }).withLock(async () => 'never')).rejects.toThrow(/another governagents process/);
      expect(existsSync(file)).toBe(true);
      // ...and so does any owner reported alive, until the maximum hold.
      plant('4242:mid-refresh');
      const alive: number[] = [];
      await expect(fileRefreshLock(file, { timeoutMs: 1_000, isProcessAlive: (pid) => { alive.push(pid); return true; }, ...clockAt(lockedAt + REFRESH_LOCK_STALE_MS + 5_000) }).withLock(async () => 'never')).rejects.toThrow(/another governagents process/);
      expect(alive[0]).toBe(4242);
      // A dead owner's lock is taken over once it is stale.
      expect(await fileRefreshLock(file, { timeoutMs: 1_000, isProcessAlive: () => false, ...clockAt(lockedAt + REFRESH_LOCK_STALE_MS + 5_000) }).withLock(async () => 'ran')).toBe('ran');
      expect(existsSync(file)).toBe(false);
      // A pid alive past the maximum hold was reused, or its holder hung: taken over.
      plant('4242:hung');
      expect(await fileRefreshLock(file, { timeoutMs: 1_000, isProcessAlive: () => true, ...clockAt(lockedAt + REFRESH_LOCK_MAX_HOLD_MS + 5_000) }).withLock(async () => 'ran')).toBe('ran');
      expect(existsSync(file)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('a refused refresh, a revoked token and a missing login ask for a new sign-in', async () => {
    const api = fakeApi();
    const store = new MemoryStore(api.login({ refreshToken: 'swyc_replaced', accessExpiresAt: new Date(NOW - 1).toISOString() }));
    const client = new CliApiClient({ store, now: () => NOW });
    const refused = await client.request('GET', '/cli/me').catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(CliLoginRequiredError);
    expect((refused as CliLoginRequiredError).reason).toBe('refresh-refused');
    const revoked = await new CliApiClient({ store: new MemoryStore(api.login({ accessToken: 'swyc_revoked' })), now: () => NOW }).request('GET', '/cli/me').catch((e: unknown) => e);
    expect((revoked as CliLoginRequiredError).reason).toBe('token-refused');
    expect((revoked as Error).message).toContain('governagents init');
    const none = await new CliApiClient({ store: new MemoryStore(null), now: () => NOW }).request('GET', '/cli/me').catch((e: unknown) => e);
    expect((none as CliLoginRequiredError).reason).toBe('not-logged-in');
    // Other errors are API errors with the status.
    const failed = await new CliApiClient({ store: new MemoryStore(api.login()), now: () => NOW }).request('GET', '/cli/fail').catch((e: unknown) => e);
    expect(failed).toBeInstanceOf(CliApiError);
    expect((failed as CliApiError).status).toBe(500);
    expect((failed as Error).message).toContain('it broke');
  });

  it('apiBase must be https (or loopback) and on the pinned host; a refresh answer naming another origin is taken only under those rules', async () => {
    const api = fakeApi({ apiBase: () => 'https://elsewhere.example.test' });
    const store = new MemoryStore(api.login());
    expect(() => new CliApiClient({ store }).origin({ apiBase: 'http://app.example.test' })).toThrow(/https/);
    expect(new CliApiClient({ store }).origin({ apiBase: 'https://app.example.test/x' })).toBe('https://app.example.test');
    expect(() => new CliApiClient({ store, pinnedHost: 'app.example.test' }).origin({ apiBase: 'https://evil.example.test' })).toThrow(/pinned to app\.example\.test/);
    // Pinned to the fake server's host: requests go there; the refresh answer's other origin is not adopted.
    const pinnedHost = new URL(api.origin).host;
    const client = new CliApiClient({ store, pinnedHost, now: () => NOW });
    await client.refresh(store.login!);
    expect(store.login!.apiBase).toBe(api.origin);
    // A login pointed at another host is refused before anything is sent.
    const before = api.seen.length;
    const moved = new CliApiClient({ store: new MemoryStore(api.login({ apiBase: 'https://evil.example.test' })), pinnedHost, now: () => NOW });
    await expect(moved.request('GET', '/cli/me')).rejects.toThrow(/pinned/);
    expect(api.seen.length).toBe(before);
  });
});

describe('governagents logout', () => {
  it('revokes on the server and deletes the login from every store', async () => {
    const api = fakeApi();
    const keychain = new MemoryStore(api.login());
    const file = new MemoryStore(api.login());
    const out: string[] = [];
    const r = await logout({ stores: [keychain, file], clientOptions: { now: () => NOW }, write: (l) => out.push(l), warn: (l) => out.push(`warn: ${l}`) });
    expect(r).toMatchObject({ code: 0, serverRevoked: true });
    expect(api.state.revokedSessions).toBe(1);
    expect(api.seen.find((s) => s.path.endsWith('/cli/session/revoke'))).toMatchObject({ method: 'POST', authorization: 'Bearer swyc_access0' });
    expect(keychain.login).toBeNull();
    expect(file.login).toBeNull();
    expect(out.join('\n')).toContain('Signed out');
    expect(out.join('\n')).not.toContain('swyc_');
  });

  it('a login the server no longer knows is removed with exit 0; no login at all is exit 0 too', async () => {
    const api = fakeApi();
    const store = new MemoryStore(api.login({ accessToken: 'swyc_gone' }));
    const r = await logout({ stores: [store], clientOptions: { now: () => NOW }, write: () => {}, warn: () => {} });
    expect(r).toMatchObject({ code: 0, serverRevoked: false });
    expect(store.login).toBeNull();
    const out: string[] = [];
    expect(await logout({ stores: [new MemoryStore(null)], write: (l) => out.push(l) })).toEqual({ code: 0, serverRevoked: null, deletedFrom: [] });
    expect(out[0]).toContain('Not signed in');
  });

  it('with the server unreachable: deleted locally anyway, exit 1, and the console path to revoke it', async () => {
    const store = new MemoryStore({ version: 1, accessToken: 'swyc_x', refreshToken: 'swyc_y', accessExpiresAt: new Date(NOW + 3600_000).toISOString(), tenant: { slug: 'acme', name: 'Acme' }, user: null, apiBase: 'http://127.0.0.1:9', savedAt: new Date(NOW).toISOString() });
    const warnings: string[] = [];
    const r = await logout({ stores: [store], clientOptions: { now: () => NOW }, write: () => {}, warn: (l) => warnings.push(l) });
    expect(r.code).toBe(1);
    expect(store.login).toBeNull();
    expect(warnings.join('\n')).toContain('/t/acme/admin/security');
  });
});

describe('governagents logout: the dispatcher entry and unreadable stores', () => {
  it('logoutMain with no login anywhere exits 0 and creates nothing', async () => {
    const { logoutMain } = await import('../src/commands/logout');
    const home = mkdtempSync(path.join(tmpdir(), 'swy-logout-'));
    try {
      const out: string[] = [];
      const savedWrite = process.stdout.write.bind(process.stdout);
      process.stdout.write = ((chunk: string) => { out.push(String(chunk)); return true; }) as typeof process.stdout.write;
      let code: number;
      try {
        code = await logoutMain([], { platform: 'linux', home, searchPath: [path.join(home, 'none')], hasSessionBus: () => false });
      } finally {
        process.stdout.write = savedWrite;
      }
      expect(code).toBe(0);
      expect(out.join('')).toContain('Not signed in');
      expect(existsSync(path.join(home, '.governagents'))).toBe(false);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it('a store that cannot be read or deleted is reported and the others are still cleared', async () => {
    const api = fakeApi();
    const broken: CredentialStore = { backend: 'secret-service', isolation: 'none', read: async () => { throw new Error('locked'); }, write: async () => {}, delete: async () => { throw new Error('locked'); } };
    const good = new MemoryStore(api.login());
    const warnings: string[] = [];
    const r = await logout({ stores: [broken, good], clientOptions: { now: () => NOW }, write: () => {}, warn: (l) => warnings.push(l) });
    expect(r).toMatchObject({ code: 0, serverRevoked: true, deletedFrom: ['file'] });
    expect(warnings.filter((w) => w.includes('locked')).length).toBe(2);
    expect(good.login).toBeNull();
  });
});
