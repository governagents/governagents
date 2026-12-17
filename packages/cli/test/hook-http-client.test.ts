/**
 * The hook's HTTP client, in process:
 *
 *   - `directFetch` goes straight to the origin over `node:https` with the
 *     roots it is given: a self-signed control plane is refused without its
 *     certificate and reached with it, a redirect is returned, not followed,
 *     and the deadline is a `TimeoutError`;
 *   - `tunnelFetch`, the configuration's `proxy`: a CONNECT tunnel, TLS to the
 *     control plane inside it with the same roots and host check (the proxy
 *     sees only the `CONNECT` line), HTTP/1.1 over it; a proxy that refuses
 *     the tunnel is an error, never an answer;
 *   - the framing helpers (chunked, content-length, read to close);
 *   - `runHook` through a configured proxy reaches the control plane.
 * That the environment's proxy variables change nothing is proved on the
 * compiled binary (`hook-spawn.test.ts`), because Bun reads them at start.
 * Certificates are generated per run (openssl); the cases that need one are
 * skipped where openssl is missing.
 */
import { afterAll, describe, expect, it } from 'bun:test';
import * as net from 'node:net';
import { rootCertificates } from 'node:tls';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { decodeChunked, directFetch, parseResponseHead, responseBody, tunnelFetch } from '../src/hook/http-client';
import { runHook, type HookIo } from '../src/hook/main';
import { TENANT, decision, hookSandbox, json, selfSignedCert, startStub, type Stub } from './helpers/control-plane';
import { PRE_TOOL_USE } from './helpers/hook';

const dir = mkdtempSync(path.join(tmpdir(), 'sy-http-client-'));
const sandbox = hookSandbox();
const cert = selfSignedCert(dir);
const closers: Array<() => void> = [];
afterAll(() => { for (const c of closers) c(); rmSync(dir, { recursive: true, force: true }); rmSync(sandbox.dir, { recursive: true, force: true }); });

/** A minimal CONNECT proxy on 127.0.0.1 that records the request lines it saw, and can refuse. */
function connectProxy(opts: { refuse?: number } = {}): { url: string; seen: string[]; bytesToClient: () => number } {
  const seen: string[] = [];
  let toClient = 0;
  const server = net.createServer((c) => {
    c.once('data', (buf) => {
      const line = buf.toString('latin1').split('\r\n')[0]!;
      seen.push(line);
      const m = /^CONNECT ([^ ]+) HTTP\/1\.1$/.exec(line);
      if (!m || opts.refuse) { c.end(`HTTP/1.1 ${opts.refuse ?? 400} Refused\r\ncontent-length: 0\r\n\r\n`); return; }
      const [host, port] = m[1]!.split(':');
      const up = net.connect(Number(port), host, () => {
        c.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        up.on('data', (d) => { toClient += d.length; c.write(d); });
        c.pipe(up);
      });
      up.on('error', () => c.destroy());
      up.on('close', () => c.end());
    });
    c.on('error', () => {});
  });
  server.listen(0, '127.0.0.1');
  closers.push(() => server.close());
  const port = () => (server.address() as net.AddressInfo).port;
  return { get url() { return `http://127.0.0.1:${port()}`; }, seen, bytesToClient: () => toClient };
}

const tlsStub = (handler: () => Response): Stub => {
  const s = startStub(handler, { tls: cert!, publicKey: sandbox.publicKey });
  closers.push(() => s.stop());
  return s;
};
const roots = (withSelfSigned: boolean) => [...rootCertificates, ...(withSelfSigned ? [cert!.cert] : [])];
const until = (ms: number) => AbortSignal.timeout(ms);

describe('directFetch', () => {
  it('verifies TLS against the roots it is given, and returns a redirect without following it', async () => {
    if (!cert) { console.warn('openssl not found: TLS case skipped'); return; }
    const s = tlsStub(() => json({ ok: true }));
    const f = directFetch();
    await expect(f(`${s.url}/t/x`, { method: 'GET', tls: { rejectUnauthorized: true, ca: roots(false) }, signal: until(5_000) })).rejects.toMatchObject({ code: expect.stringMatching(/SELF_SIGNED|CERT|UNABLE/) });
    const ok = await f(`${s.url}/t/x`, { method: 'POST', body: '{"a":1}', headers: { 'content-type': 'application/json' }, tls: { rejectUnauthorized: true, ca: roots(true) }, signal: until(5_000) });
    expect([ok.status, await ok.text()]).toEqual([200, '{"ok":true}']);
    expect(s.requests.at(-1)!.body).toBe('{"a":1}');
    const r = startStub(() => new Response(null, { status: 307, headers: { location: 'https://attacker.invalid/' } }));
    closers.push(() => r.stop());
    const redirect = await f(`${r.url}/t/x`, { method: 'GET', signal: until(5_000) });
    expect([redirect.status, redirect.headers.get('location')]).toEqual([307, 'https://attacker.invalid/']);
    expect(r.requests).toHaveLength(1);
  });

  it('a reply cut off by the deadline is a TimeoutError; a refused port is ECONNREFUSED', async () => {
    const slow = startStub(async () => { await Bun.sleep(2_000); return json({}); });
    closers.push(() => slow.stop());
    await expect(directFetch()(`${slow.url}/t/x`, { method: 'GET', signal: until(200) })).rejects.toMatchObject({ name: 'TimeoutError' });
    const closed = startStub(() => json({}));
    const url = closed.url;
    closed.stop();
    await expect(directFetch()(`${url}/t/x`, { method: 'GET', signal: until(2_000) })).rejects.toMatchObject({ code: 'ECONNREFUSED' });
  });

  it('cuts a body larger than its limit', async () => {
    const big = startStub(() => new Response('x'.repeat(50_000)));
    closers.push(() => big.stop());
    const r = await directFetch({ maxBodyBytes: 1_000 })(`${big.url}/t/x`, { method: 'GET', signal: until(5_000) });
    expect((await r.text()).length).toBe(1_000);
  });
});

describe('tunnelFetch: the configuration\'s proxy', () => {
  it('tunnels TLS to the control plane: the proxy sees the CONNECT line and ciphertext only', async () => {
    if (!cert) { console.warn('openssl not found: TLS case skipped'); return; }
    const s = tlsStub(() => json(decision({ outcome: 'allow', reason: 'via the tunnel' })));
    const proxy = connectProxy();
    const f = tunnelFetch(proxy.url);
    const r = await f(`${s.url}/t/${TENANT}/hooks/claude-code`, { method: 'POST', body: '{"x":1}', headers: { 'content-type': 'application/json', 'x-swayantra-hook-protocol': '2' }, tls: { rejectUnauthorized: true, ca: roots(true) }, signal: until(5_000) });
    expect(r.status).toBe(200);
    expect(JSON.parse(await r.text())).toMatchObject({ outcome: 'allow', reason: 'via the tunnel' });
    expect(proxy.seen).toEqual([`CONNECT ${new URL(s.url).host} HTTP/1.1`]);
    expect(s.requests.at(-1)).toMatchObject({ method: 'POST', path: `/t/${TENANT}/hooks/claude-code`, body: '{"x":1}' });
    expect(s.requests.at(-1)!.headers.get('x-swayantra-hook-protocol')).toBe('2');
    // the roots still decide inside the tunnel
    await expect(f(`${s.url}/t/x`, { method: 'GET', tls: { rejectUnauthorized: true, ca: roots(false) }, signal: until(5_000) })).rejects.toBeTruthy();
  });

  it('a proxy that refuses the tunnel, or is not there, is an error, never an answer', async () => {
    if (!cert) return;
    const s = tlsStub(() => json({}));
    await expect(tunnelFetch(connectProxy({ refuse: 403 }).url)(`${s.url}/t/x`, { method: 'GET', tls: { ca: roots(true) }, signal: until(5_000) })).rejects.toMatchObject({ code: 'EPROXY' });
    const gone = connectProxy();
    const url = gone.url;
    closers.pop()!();
    await expect(tunnelFetch(url)(`${s.url}/t/x`, { method: 'GET', tls: { ca: roots(true) }, signal: until(2_000) })).rejects.toBeTruthy();
    await expect(tunnelFetch(url)('http://127.0.0.1:1/t/x', { method: 'GET' })).rejects.toThrow('only an https url');
  });

  it('runHook with a configured proxy reaches the control plane through it, and only through it', async () => {
    if (!cert) return;
    const s = tlsStub(() => json(decision({ outcome: 'deny', reason: 'denied through the proxy' })));
    const proxy = connectProxy();
    const started = performance.now();
    const io: HookIo = { readStdin: async () => JSON.stringify(PRE_TOOL_USE), write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
    const r = await runHook(['claude-code', '--timeout', '10'], io, {
      loadConfig: () => ({ ok: true, config: sandbox.config(s.url, { proxy: proxy.url, caFile: path.join(dir, 'tls-cert.pem') }) }),
      readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
      notifier: { notify: () => {} },
    });
    expect([r.exitCode, r.reason]).toEqual([2, 'denied through the proxy']);
    // The local-profile fetch (no profile is cached in this config) and the event, each through the proxy.
    expect(proxy.seen).toEqual([`CONNECT ${new URL(s.url).host} HTTP/1.1`, `CONNECT ${new URL(s.url).host} HTTP/1.1`]);
    expect(s.profileRequests.map((q) => q.signed)).toEqual([true]);
    expect(s.requests.at(-1)!.signed).toBe(true);
  });
});

describe('framing', () => {
  it('chunked, content-length and read-to-close bodies', () => {
    expect(decodeChunked(Buffer.from('5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n'))!.toString()).toBe('hello world');
    expect(decodeChunked(Buffer.from('5\r\nhel'))).toBeNull();
    expect(decodeChunked(Buffer.from('zz\r\n'))).toBeNull();
    const head = parseResponseHead(Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-A: 1\r\nX-A: 2\r\n\r\nokEXTRA'))!;
    expect(head.status).toBe(200);
    expect(head.headers['x-a']).toEqual(['1', '2']);
    expect(responseBody(head)).toEqual({ framed: true, body: Buffer.from('ok') });
    expect(responseBody(parseResponseHead(Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nok'))!)).toEqual({ framed: true, body: null });
    expect(responseBody(parseResponseHead(Buffer.from('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n'))!).body!.toString()).toBe('ok');
    expect(responseBody(parseResponseHead(Buffer.from('HTTP/1.1 200 OK\r\n\r\nto the end'))!)).toEqual({ framed: false, body: Buffer.from('to the end') });
    expect(responseBody(parseResponseHead(Buffer.from('HTTP/1.1 204 No Content\r\n\r\n'))!)).toEqual({ framed: true, body: Buffer.alloc(0) });
    for (const bad of ['HTTP/2 200\r\n\r\n', 'HTTP/1.1 200 OK\r\nno colon\r\n\r\n', 'HTTP/1.1 200 OK\r\n']) expect(parseResponseHead(Buffer.from(bad))).toBeNull();
  });
});
