/**
 * `deviceLogin()` against a fake device-flow server on
 * 127.0.0.1, with a virtual clock (the `sleep` and `now` seams):
 *
 *   - interactive: the code and URI on stdout, polling at the interval, form-encoded token
 *     requests with the device-code grant, and the tokens returned, never printed;
 *   - `slow_down` grows the interval by 5 s for every later poll;
 *   - polling stops at the code's expiry (and on the server's expired_token / access_denied);
 *   - `--non-interactive`: exactly one JSON line `{verification_uri, user_code, next_step}`;
 *   - transient 5xx answers are retried; plain http to a non-loopback host is refused, for the
 *     base URL, the verification_uri the user is told to open and the apiBase the tokens go to;
 *   - the token response names the workspace and the approver, so `init` can show whose login it is.
 * Every code and token here is generated or obviously fake.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { DEVICE_CODE_GRANT_TYPE, NON_INTERACTIVE_NEXT_STEP, deviceBaseUrl, deviceLogin, type DeviceLoginOptions } from '../src/login/device';

interface Seen { path: string; contentType: string; body: string }
type TokenAnswer = { status: number; body: Record<string, unknown> };

const ACCESS = 'swyc_fakeAccessTokenForTheDeviceLoginTest00';
const REFRESH = 'swyc_fakeRefreshTokenForTheDeviceLoginTest0';
const APPROVED: TokenAnswer = { status: 200, body: { access_token: ACCESS, refresh_token: REFRESH, token_type: 'Bearer', expires_in: 3600, tenant: { slug: 'acme', name: 'Acme' }, user: { email: 'dev@acme.test' }, apiBase: 'https://eu.app.example.test' } };
const PENDING: TokenAnswer = { status: 400, body: { error: 'authorization_pending', interval: 5 } };

let server: ReturnType<typeof Bun.serve> | null = null;
afterEach(() => { server?.stop(true); server = null; });

/** A fake server: /code answers once, /token answers from the script (the last entry repeats). */
function fakeServer(script: TokenAnswer[], code: Record<string, unknown> = {}) {
  const seen: Seen[] = [];
  let i = 0;
  server = Bun.serve({
    hostname: '127.0.0.1',
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      seen.push({ path: url.pathname, contentType: req.headers.get('content-type') ?? '', body: await req.text() });
      if (url.pathname === '/api/v1/cli/device/code') {
        return Response.json({ device_code: 'fake-device-code-0123456789abcdefghijklmnopq', user_code: 'BCDF-GHJK', verification_uri: 'https://app.example.test/device', expires_in: 600, interval: 5, ...code });
      }
      if (url.pathname === '/api/v1/cli/device/token') {
        const answer = script[Math.min(i++, script.length - 1)]!;
        return Response.json(answer.body, { status: answer.status });
      }
      return new Response('not found', { status: 404 });
    },
  });
  return { url: `http://127.0.0.1:${server.port}`, seen };
}

/** A virtual clock: `sleep` advances it and records the waits. */
function harness(base: string, extra: Partial<DeviceLoginOptions> = {}) {
  let t = 1_000_000;
  const sleeps: number[] = [];
  const out: string[] = [];
  const err: string[] = [];
  const opts: DeviceLoginOptions = {
    baseUrl: base,
    interactive: true,
    client: { clientVersion: '0.1.0-test', hostname: 'test-host', os: 'linux', arch: 'x64' },
    sleep: async (ms) => { sleeps.push(ms); t += ms; },
    now: () => t,
    write: (line) => out.push(line),
    status: (line) => err.push(line),
    ...extra,
  };
  return { opts, sleeps, out, err };
}

describe('deviceLogin', () => {
  it('interactive: shows the code and URI, polls at the interval with the device-code grant, returns the tokens without printing them', async () => {
    const fake = fakeServer([PENDING, PENDING, APPROVED]);
    const h = harness(fake.url);
    const result = await deviceLogin(h.opts);
    expect(result).toEqual({ ok: true, tokens: { accessToken: ACCESS, refreshToken: REFRESH, tokenType: 'Bearer', expiresIn: 3600, tenant: { slug: 'acme', name: 'Acme' }, user: { email: 'dev@acme.test' }, apiBase: 'https://eu.app.example.test' } });
    expect(h.sleeps).toEqual([5000, 5000, 5000]);
    expect(h.out.join('\n')).toContain('https://app.example.test/device');
    expect(h.out.join('\n')).toContain('BCDF-GHJK');
    expect(h.err.join('\n')).toContain('Waiting for approval');
    for (const line of [...h.out, ...h.err]) {
      expect(line.includes(ACCESS)).toBe(false);
      expect(line.includes(REFRESH)).toBe(false);
      expect(line.includes('fake-device-code')).toBe(false);
    }
    const [codeReq, ...tokenReqs] = fake.seen;
    expect(codeReq!.path).toBe('/api/v1/cli/device/code');
    expect(JSON.parse(codeReq!.body)).toEqual({ client_version: '0.1.0-test', hostname: 'test-host', os: 'linux', arch: 'x64' });
    expect(tokenReqs.length).toBe(3);
    for (const r of tokenReqs) {
      expect(r.path).toBe('/api/v1/cli/device/token');
      expect(r.contentType).toBe('application/x-www-form-urlencoded');
      expect(Object.fromEntries(new URLSearchParams(r.body))).toEqual({ grant_type: DEVICE_CODE_GRANT_TYPE, device_code: 'fake-device-code-0123456789abcdefghijklmnopq' });
    }
  });

  it('slow_down grows the interval by 5 s for this and every later poll', async () => {
    const fake = fakeServer([PENDING, { status: 400, body: { error: 'slow_down' } }, PENDING, PENDING, APPROVED]);
    const h = harness(fake.url);
    expect((await deviceLogin(h.opts)).ok).toBe(true);
    expect(h.sleeps).toEqual([5000, 5000, 10000, 10000, 10000]);
  });

  it("slow_down with the server's interval takes the larger one", async () => {
    const fake = fakeServer([{ status: 400, body: { error: 'slow_down', interval: 20 } }, APPROVED]);
    const h = harness(fake.url);
    expect((await deviceLogin(h.opts)).ok).toBe(true);
    expect(h.sleeps).toEqual([5000, 20000]);
  });

  it('stops at the code expiry without another poll', async () => {
    const fake = fakeServer([PENDING], { expires_in: 12 });
    const h = harness(fake.url);
    const result = await deviceLogin(h.opts);
    expect(result).toMatchObject({ ok: false, error: 'expired_token' });
    expect(h.sleeps).toEqual([5000, 5000, 2000]);
    expect(fake.seen.filter((r) => r.path.endsWith('/token')).length).toBe(2);
  });

  it("stops on the server's expired_token, access_denied and invalid_grant", async () => {
    for (const error of ['expired_token', 'access_denied', 'invalid_grant'] as const) {
      const fake = fakeServer([PENDING, { status: 400, body: { error } }]);
      const result = await deviceLogin(harness(fake.url).opts);
      expect(result).toMatchObject({ ok: false, error });
      server?.stop(true);
      server = null;
    }
  });

  it('--non-interactive prints exactly one JSON line {verification_uri, user_code, next_step} and keeps polling', async () => {
    const fake = fakeServer([PENDING, PENDING, APPROVED]);
    const h = harness(fake.url, { interactive: false });
    expect((await deviceLogin(h.opts)).ok).toBe(true);
    expect(h.out.length).toBe(1);
    expect(JSON.parse(h.out[0]!)).toEqual({ verification_uri: 'https://app.example.test/device', user_code: 'BCDF-GHJK', next_step: NON_INTERACTIVE_NEXT_STEP });
    expect(h.err).toEqual([]);
    expect(fake.seen.filter((r) => r.path.endsWith('/token')).length).toBe(3);
  });

  it('retries transient server errors, and gives up after several in a row', async () => {
    const flaky = fakeServer([{ status: 503, body: { error: 'unavailable' } }, PENDING, APPROVED]);
    expect((await deviceLogin(harness(flaky.url).opts)).ok).toBe(true);
    server?.stop(true);
    server = null;
    const down = fakeServer([{ status: 500, body: {} }]);
    expect(await deviceLogin(harness(down.url).opts)).toMatchObject({ ok: false, error: 'server_error' });
  });

  it('refuses an unexpected code or token body', async () => {
    const badCode = fakeServer([APPROVED], { user_code: 'lower-case' });
    expect(await deviceLogin(harness(badCode.url).opts)).toMatchObject({ ok: false, error: 'bad_response' });
    server?.stop(true);
    server = null;
    const badToken = fakeServer([{ status: 200, body: { access_token: ACCESS } }]);
    expect(await deviceLogin(harness(badToken.url).opts)).toMatchObject({ ok: false, error: 'bad_response' });
  });

  it('refuses plain http to a host that is not loopback, before any request', async () => {
    let called = false;
    const fetchImpl = (async () => { called = true; return new Response('{}'); }) as unknown as typeof fetch;
    expect(await deviceLogin({ ...harness('http://app.example.test').opts, fetchImpl })).toMatchObject({ ok: false, error: 'insecure_base_url' });
    expect(called).toBe(false);
    expect(deviceBaseUrl('https://app.example.test/some/path')).toBe('https://app.example.test');
    expect(deviceBaseUrl('http://localhost:3000')).toBe('http://localhost:3000');
    expect(deviceBaseUrl('http://app.example.test')).toBeNull();
    expect(deviceBaseUrl('http://app.example.test', true)).toBe('http://app.example.test');
    expect(deviceBaseUrl('not a url')).toBeNull();
  });

  it('refuses a plain-http verification_uri or apiBase on a host that is not loopback, unless allowInsecure', async () => {
    const phish = fakeServer([APPROVED], { verification_uri: 'http://phish.example.test/device' });
    const h = harness(phish.url);
    expect(await deviceLogin(h.opts)).toMatchObject({ ok: false, error: 'bad_response' });
    expect(h.out.join('\n')).not.toContain('phish.example.test'); // never shown to the user
    server?.stop(true);
    server = null;
    const plainApi = fakeServer([{ status: 200, body: { ...APPROVED.body, apiBase: 'http://eu.app.example.test' } }]);
    expect(await deviceLogin(harness(plainApi.url).opts)).toMatchObject({ ok: false, error: 'bad_response' });
    server?.stop(true);
    server = null;
    // The user's explicit opt-in (development) accepts both.
    const dev = fakeServer([{ status: 200, body: { ...APPROVED.body, apiBase: 'http://eu.app.example.test' } }], { verification_uri: 'http://dev.example.test/device' });
    const allowed = await deviceLogin({ ...harness(dev.url).opts, allowInsecure: true });
    expect(allowed).toMatchObject({ ok: true, tokens: { apiBase: 'http://eu.app.example.test' } });
    server?.stop(true);
    server = null;
    // A server that names neither the workspace nor the approver still logs in; the fields are null.
    const old = fakeServer([{ status: 200, body: { access_token: ACCESS, refresh_token: REFRESH, token_type: 'Bearer', expires_in: 3600, tenant: { slug: 'acme' }, apiBase: 'https://app.example.test' } }]);
    expect(await deviceLogin(harness(old.url).opts)).toMatchObject({ ok: true, tokens: { tenant: { slug: 'acme', name: null }, user: null } });
  });

  it('region_mismatch with an apiBase moves the polling there once, with the same device code', async () => {
    const regionalSeen: Seen[] = [];
    const regional = Bun.serve({
      hostname: '127.0.0.1',
      port: 0,
      async fetch(req) {
        regionalSeen.push({ path: new URL(req.url).pathname, contentType: req.headers.get('content-type') ?? '', body: await req.text() });
        return Response.json(APPROVED.body);
      },
    });
    try {
      const regionalUrl = `http://127.0.0.1:${regional.port}`;
      const fake = fakeServer([{ status: 400, body: { error: 'region_mismatch', region: 'eu', apiBase: regionalUrl } }]);
      const result = await deviceLogin(harness(fake.url).opts);
      expect(result.ok).toBe(true);
      expect(fake.seen.filter((r) => r.path.endsWith('/token')).length).toBe(1);
      expect(regionalSeen.map((r) => r.path)).toEqual(['/api/v1/cli/device/token']);
      expect(new URLSearchParams(regionalSeen[0]!.body).get('device_code')).toBe('fake-device-code-0123456789abcdefghijklmnopq');
    } finally {
      regional.stop(true);
    }
    // No origin named, or a plain-http one that is not loopback: stop.
    server?.stop(true);
    server = null;
    const nowhere = fakeServer([{ status: 400, body: { error: 'region_mismatch', region: 'eu' } }]);
    expect(await deviceLogin(harness(nowhere.url).opts)).toMatchObject({ ok: false, error: 'region_mismatch' });
    server?.stop(true);
    server = null;
    const insecure = fakeServer([{ status: 400, body: { error: 'region_mismatch', region: 'eu', apiBase: 'http://eu.example.test' } }]);
    expect(await deviceLogin(harness(insecure.url).opts)).toMatchObject({ ok: false, error: 'region_mismatch' });
  });

  it('stops when aborted', async () => {
    const fake = fakeServer([PENDING]);
    const ctrl = new AbortController();
    const h = harness(fake.url, { sleep: async () => { ctrl.abort(); } , signal: ctrl.signal });
    expect(await deviceLogin(h.opts)).toMatchObject({ ok: false, error: 'aborted' });
  });
});
