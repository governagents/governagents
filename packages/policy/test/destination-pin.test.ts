/**
 * The default transport of the destination guard against real
 * sockets: a local TLS server with a self-signed certificate for a test name.
 * It must connect to the given address (the name does not resolve at all),
 * verify the certificate against the original name, and fail on a mismatch.
 * Through a local CONNECT proxy in HTTPS_PROXY, the tunnel must target the
 * vetted address, not the name, and the certificate is still checked against
 * the name.
 *
 * The key and certificate are generated at test time with openssl into a temp
 * directory, so no private key is committed (the gitleaks gate stays green).
 * CI fails when openssl is missing; locally the suite skips with a reason.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type tls from 'node:tls';
import { createPinnedTransport, pinnedTransport, TransportError, type TransportRequest } from '../src/destination';

const NAME = 'pin.swayantra.test'; // .test is reserved (RFC 6761): it never resolves
const ALT = 'alt.swayantra.test'; // a second name on the same certificate (the keep-alive cases)
const OPENSSL = Bun.which('openssl');

function makeCert(dir: string): { key: Buffer; cert: Buffer } | string {
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  const r = spawnSync(OPENSSL as string, ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', keyPath, '-out', certPath, '-days', '1', '-subj', `/CN=${NAME}`, '-addext', `subjectAltName=DNS:${NAME},DNS:${ALT}`], { encoding: 'utf8' });
  if (r.status !== 0) return `openssl req failed: ${r.stderr}`;
  return { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) };
}

async function listen(server: net.Server, host: string): Promise<number> {
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, () => resolve());
  });
  return (server.address() as net.AddressInfo).port;
}

/** Each accepted TLS connection gets an id, answered in `x-conn`: the keep-alive cases compare them. */
const connIds = new WeakMap<object, number>();
let lastConnId = 0;
function trackConnections(server: https.Server): void {
  server.on('secureConnection', (socket: tls.TLSSocket) => { connIds.set(socket, ++lastConnId); });
}

function echo(req: http.IncomingMessage, res: http.ServerResponse) {
  res.setHeader('x-conn', String(connIds.get(req.socket) ?? 0));
  if (req.url === '/slow') return; // never answers
  if (req.url === '/delay') {
    setTimeout(() => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('late'); }, 400);
    return;
  }
  if (req.url === '/big') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    for (let i = 0; i < 64; i++) res.write('x'.repeat(4096));
    return res.end();
  }
  if (req.url === '/redirect') {
    res.writeHead(302, { location: 'https://169.254.169.254/' });
    return res.end('MARKER redirect body');
  }
  const chunks: Buffer[] = [];
  req.on('data', (c: Buffer) => chunks.push(c));
  req.on('end', () => {
    const sock = req.socket as tls.TLSSocket;
    res.writeHead(200, { 'content-type': 'application/json', 'x-multi': ['a', 'b'] });
    res.end(JSON.stringify({ method: req.method, url: req.url, host: req.headers.host, sni: sock.servername ?? null, type: req.headers['content-type'] ?? null, length: req.headers['content-length'] ?? null, body: Buffer.concat(chunks).toString('utf8') }));
  });
}

function request(over: Partial<TransportRequest> & { url: URL }): TransportRequest {
  return { hostname: NAME, address: '127.0.0.1', family: 4, method: 'GET', headers: {}, body: null, timeoutMs: 5_000, maxBodyBytes: 64 * 1024, ...over };
}

const json = (body: Uint8Array) => JSON.parse(new TextDecoder().decode(body)) as Record<string, unknown>;

async function reason(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return 'resolved';
  } catch (err) {
    expect(err).toBeInstanceOf(TransportError);
    expect((err as Error).message).toBe((err as TransportError).reason);
    return (err as TransportError).reason;
  }
}

if (!OPENSSL) {
  if (process.env.CI) {
    describe('destination pin (default transport)', () => {
      it('needs openssl on PATH in CI', () => {
        throw new Error('destination-pin.test.ts: openssl is required in CI to generate the test certificate');
      });
    });
  } else {
    console.warn('destination-pin.test.ts skipped: openssl not found on PATH (CI fails instead)');
    describe.skip('destination pin (default transport)', () => {
      it('skipped', () => {});
    });
  }
} else {
  describe('destination pin (default transport)', () => {
    let dir = '';
    let cert: Buffer;
    let tlsServer: https.Server;
    let tlsPort = 0;
    let plainServer: http.Server;
    let plainPort = 0;
    let proxy: net.Server;
    let proxyPort = 0;
    let closedPort = 0;
    const connects: Array<{ line: string; auth: string | null }> = [];
    let proxyRefuses = false;
    const saved = { HTTPS_PROXY: process.env.HTTPS_PROXY, HTTP_PROXY: process.env.HTTP_PROXY, NO_PROXY: process.env.NO_PROXY, https_proxy: process.env.https_proxy, http_proxy: process.env.http_proxy, no_proxy: process.env.no_proxy };

    beforeAll(async () => {
      for (const k of Object.keys(saved)) delete process.env[k];
      dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sy-pin-'));
      const made = makeCert(dir);
      if (typeof made === 'string') throw new Error(made);
      cert = made.cert;
      tlsServer = https.createServer({ key: made.key, cert: made.cert }, echo);
      trackConnections(tlsServer);
      tlsPort = await listen(tlsServer, '127.0.0.1');
      plainServer = http.createServer(echo);
      plainPort = await listen(plainServer, '127.0.0.1');
      proxy = net.createServer((client) => {
        let head = Buffer.alloc(0);
        const onData = (chunk: Buffer) => {
          head = Buffer.concat([head, chunk]);
          const end = head.indexOf('\r\n\r\n');
          if (end < 0) return;
          client.removeListener('data', onData);
          const lines = head.subarray(0, end).toString('latin1').split('\r\n');
          const authLine = lines.find((l) => l.toLowerCase().startsWith('proxy-authorization:'));
          connects.push({ line: lines[0] as string, auth: authLine ? authLine.slice(authLine.indexOf(':') + 1).trim() : null });
          const m = (lines[0] as string).match(/^CONNECT (\S+):(\d+) HTTP\/1\.1$/);
          if (proxyRefuses || !m) {
            client.end('HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n');
            return;
          }
          const upstream = net.connect(Number(m[2]), (m[1] as string).replace(/^\[|\]$/g, ''), () => {
            client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
            const rest = head.subarray(end + 4);
            if (rest.length) upstream.write(rest);
            upstream.pipe(client);
            client.pipe(upstream);
          });
          upstream.on('error', () => client.destroy());
          client.on('error', () => upstream.destroy());
        };
        client.on('data', onData);
      });
      proxyPort = await listen(proxy, '127.0.0.1');
      const probe = net.createServer();
      closedPort = await listen(probe, '127.0.0.1');
      await new Promise<void>((r) => probe.close(() => r()));
    });

    afterAll(async () => {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      tlsServer?.closeAllConnections?.();
      plainServer?.closeAllConnections?.();
      await Promise.all([tlsServer, plainServer, proxy].map((s) => new Promise<void>((r) => (s ? s.close(() => r()) : r()))));
      if (dir) fs.rmSync(dir, { recursive: true, force: true });
    });

    it('connects to the given address and verifies the certificate against the original name', async () => {
      const transport = createPinnedTransport({ ca: cert, env: {} });
      const res = await transport(request({ url: new URL(`https://${NAME}:${tlsPort}/collector?x=1`), method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer t' }, body: new TextEncoder().encode('{"e":1}') }));
      expect(res.status).toBe(200);
      expect(res.truncated).toBe(false);
      expect(res.headers['content-type']).toBe('application/json');
      expect(res.headers['x-multi']).toBe('a, b');
      expect(json(res.body)).toEqual({ method: 'POST', url: '/collector?x=1', host: `${NAME}:${tlsPort}`, sni: NAME, type: 'application/json', length: '7', body: '{"e":1}' });
    });

    it('fails with tls-error on a name mismatch, and on an untrusted certificate', async () => {
      const transport = createPinnedTransport({ ca: cert, env: {} });
      expect(await reason(transport(request({ url: new URL(`https://wrong.swayantra.test:${tlsPort}/`), hostname: 'wrong.swayantra.test' })))).toBe('tls-error');
      // The address itself is not a name the certificate carries.
      expect(await reason(transport(request({ url: new URL(`https://127.0.0.1:${tlsPort}/`), hostname: '127.0.0.1' })))).toBe('tls-error');
      // Without our CA the system store is used, and the self-signed certificate is refused.
      const system = createPinnedTransport({ env: {} });
      expect(await reason(system(request({ url: new URL(`https://${NAME}:${tlsPort}/`) })))).toBe('tls-error');
      const prev = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
      process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
      try {
        expect(await reason(system(request({ url: new URL(`https://${NAME}:${tlsPort}/`) })))).toBe('tls-error');
      } finally {
        if (prev === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
        else process.env.NODE_TLS_REJECT_UNAUTHORIZED = prev;
      }
    });

    it('reads no body when maxBodyBytes is 0, caps it otherwise, and returns a redirect as a plain answer', async () => {
      const transport = createPinnedTransport({ ca: cert, env: {} });
      const none = await transport(request({ url: new URL(`https://${NAME}:${tlsPort}/big`), maxBodyBytes: 0 }));
      expect({ status: none.status, len: none.body.byteLength, truncated: none.truncated }).toEqual({ status: 200, len: 0, truncated: false });
      const capped = await transport(request({ url: new URL(`https://${NAME}:${tlsPort}/big`), maxBodyBytes: 10_000 }));
      expect({ status: capped.status, len: capped.body.byteLength, truncated: capped.truncated }).toEqual({ status: 200, len: 10_000, truncated: true });
      const exact = await transport(request({ url: new URL(`https://${NAME}:${tlsPort}/big`), maxBodyBytes: 64 * 4096 }));
      expect({ len: exact.body.byteLength, truncated: exact.truncated }).toEqual({ len: 64 * 4096, truncated: false });
      const redirect = await transport(request({ url: new URL(`https://${NAME}:${tlsPort}/redirect`), maxBodyBytes: 0 }));
      expect({ status: redirect.status, location: redirect.headers.location, len: redirect.body.byteLength }).toEqual({ status: 302, location: 'https://169.254.169.254/', len: 0 });
    });

    it('maps a refused connection to unreachable and a silent server to timeout', async () => {
      const transport = createPinnedTransport({ ca: cert, env: {} });
      expect(await reason(transport(request({ url: new URL(`https://${NAME}:${closedPort}/`) })))).toBe('unreachable');
      // A refused connection sent nothing, so guardedFetch may try the next vetted address.
      expect(await transport(request({ url: new URL(`https://${NAME}:${closedPort}/`) })).catch((e: TransportError) => e.connectFailed)).toBe(true);
      const started = Date.now();
      expect(await reason(transport(request({ url: new URL(`https://${NAME}:${tlsPort}/slow`), timeoutMs: 150 })))).toBe('timeout');
      expect(Date.now() - started).toBeLessThan(3_000);
    });

    it('speaks plain http to the given address when the caller allows http', async () => {
      const transport = createPinnedTransport({ env: {} });
      const res = await transport(request({ url: new URL(`http://${NAME}:${plainPort}/x`), method: 'PUT', body: new TextEncoder().encode('b') }));
      expect(json(res.body)).toMatchObject({ method: 'PUT', url: '/x', host: `${NAME}:${plainPort}`, body: 'b' });
    });

    it('through HTTPS_PROXY: the tunnel targets the vetted address and the certificate is still checked against the name', async () => {
      process.env.HTTPS_PROXY = `http://127.0.0.1:${proxyPort}`;
      try {
        connects.length = 0;
        const transport = createPinnedTransport({ ca: cert });
        const res = await transport(request({ url: new URL(`https://${NAME}:${tlsPort}/via-proxy`), method: 'POST', body: new TextEncoder().encode('p') }));
        expect(res.status).toBe(200);
        expect(json(res.body)).toMatchObject({ url: '/via-proxy', host: `${NAME}:${tlsPort}`, sni: NAME, body: 'p' });
        expect(connects).toEqual([{ line: `CONNECT 127.0.0.1:${tlsPort} HTTP/1.1`, auth: null }]);
        expect(connects[0]!.line).not.toContain(NAME);
        connects.length = 0;
        expect(await reason(transport(request({ url: new URL(`https://wrong.swayantra.test:${tlsPort}/`), hostname: 'wrong.swayantra.test' })))).toBe('tls-error');
        expect(connects).toEqual([{ line: `CONNECT 127.0.0.1:${tlsPort} HTTP/1.1`, auth: null }]);
      } finally {
        delete process.env.HTTPS_PROXY;
      }
    });

    it('sends proxy credentials, honours NO_PROXY, and fails closed when the proxy refuses or is unusable', async () => {
      connects.length = 0;
      const withAuth = createPinnedTransport({ ca: cert, env: { HTTPS_PROXY: `http://op%40corp:s3cr%3At@127.0.0.1:${proxyPort}` } });
      expect((await withAuth(request({ url: new URL(`https://${NAME}:${tlsPort}/`) }))).status).toBe(200);
      expect(connects[0]!.auth).toBe(`Basic ${Buffer.from('op@corp:s3cr:t').toString('base64')}`);

      connects.length = 0;
      const bypass = createPinnedTransport({ ca: cert, env: { HTTPS_PROXY: `http://127.0.0.1:${proxyPort}`, NO_PROXY: `localhost,.swayantra.test` } });
      expect((await bypass(request({ url: new URL(`https://${NAME}:${tlsPort}/`) }))).status).toBe(200);
      expect(connects).toEqual([]);

      const lower = createPinnedTransport({ ca: cert, env: { https_proxy: `127.0.0.1:${proxyPort}` } });
      expect((await lower(request({ url: new URL(`https://${NAME}:${tlsPort}/`) }))).status).toBe(200);
      expect(connects).toHaveLength(1);

      proxyRefuses = true;
      try {
        expect(await reason(createPinnedTransport({ ca: cert, env: { HTTPS_PROXY: `http://127.0.0.1:${proxyPort}` } })(request({ url: new URL(`https://${NAME}:${tlsPort}/`) })))).toBe('unreachable');
        // a refused tunnel sent nothing of the request either
        expect(await createPinnedTransport({ ca: cert, env: { HTTPS_PROXY: `http://127.0.0.1:${proxyPort}` } })(request({ url: new URL(`https://${NAME}:${tlsPort}/`) })).catch((e: TransportError) => e.connectFailed)).toBe(true);
      } finally {
        proxyRefuses = false;
      }
      expect(await reason(createPinnedTransport({ ca: cert, env: { HTTPS_PROXY: `http://127.0.0.1:${closedPort}` } })(request({ url: new URL(`https://${NAME}:${tlsPort}/`) })))).toBe('unreachable');
      expect(await reason(createPinnedTransport({ ca: cert, env: { HTTPS_PROXY: `https://127.0.0.1:${proxyPort}` } })(request({ url: new URL(`https://${NAME}:${tlsPort}/`) })))).toBe('unreachable');
      expect(await reason(createPinnedTransport({ ca: cert, env: { HTTPS_PROXY: 'http://[bad' } })(request({ url: new URL(`https://${NAME}:${tlsPort}/`) })))).toBe('unreachable');
    });

    it('through HTTP_PROXY for an http destination, also by CONNECT to the vetted address', async () => {
      connects.length = 0;
      const transport = createPinnedTransport({ env: { HTTP_PROXY: `http://127.0.0.1:${proxyPort}`, HTTPS_PROXY: 'http://127.0.0.1:1' } });
      const res = await transport(request({ url: new URL(`http://${NAME}:${plainPort}/plain`) }));
      expect(json(res.body)).toMatchObject({ url: '/plain', host: `${NAME}:${plainPort}` });
      expect(connects).toEqual([{ line: `CONNECT 127.0.0.1:${plainPort} HTTP/1.1`, auth: null }]);
    });

    it('a request the http client rejects is unreachable, directly and inside the tunnel callback (no uncaught throw)', async () => {
      const bad = { 'x-injected': 'a\r\nhost: inside.corp' };
      expect(await reason(createPinnedTransport({ ca: cert, env: {} })(request({ url: new URL(`https://${NAME}:${tlsPort}/`), headers: bad })))).toBe('unreachable');
      expect(await reason(createPinnedTransport({ ca: cert, env: { HTTPS_PROXY: `http://127.0.0.1:${proxyPort}` } })(request({ url: new URL(`https://${NAME}:${tlsPort}/`), headers: bad })))).toBe('unreachable');
      expect(await reason(createPinnedTransport({ env: { HTTP_PROXY: `http://127.0.0.1:${proxyPort}` } })(request({ url: new URL(`http://${NAME}:${plainPort}/`), method: 'BAD METHOD' })))).toBe('unreachable');
      expect(await reason(createPinnedTransport({ ca: cert, env: { HTTPS_PROXY: `http://%zz:x@127.0.0.1:${proxyPort}` } })(request({ url: new URL(`https://${NAME}:${tlsPort}/`) })))).toBe('unreachable');
    });

    it('the exported default transport reads process.env and uses the system CA store', async () => {
      expect(await reason(pinnedTransport(request({ url: new URL(`https://${NAME}:${tlsPort}/`) })))).toBe('tls-error');
    });

    it('keepAlive: one connection per name, address and port, reused only after a complete answer; off by default', async () => {
      const transport = createPinnedTransport({ ca: cert, env: {}, keepAlive: true });
      const url = new URL(`https://${NAME}:${tlsPort}/k`);
      const conn = async (over: Partial<TransportRequest> = {}) => {
        const res = await transport(request({ url, ...over }));
        expect(res.status).toBe(200);
        return Number(res.headers['x-conn']);
      };
      const first = await conn({ method: 'POST', headers: { 'content-type': 'application/json' }, body: new TextEncoder().encode('{"i":0}') });
      expect(first).toBeGreaterThan(0);
      expect([await conn(), await conn({ method: 'POST', body: new TextEncoder().encode('b') })]).toEqual([first, first]);
      // another name the certificate also carries, at the same address and port: its own connection and TLS check
      const alt = { url: new URL(`https://${ALT}:${tlsPort}/k`), hostname: ALT };
      const altConn = await conn(alt);
      expect(altConn).not.toBe(first);
      expect(await conn(alt)).toBe(altConn);
      expect(json((await transport(request(alt))).body)).toMatchObject({ sni: ALT, host: `${ALT}:${tlsPort}` });
      // a name the certificate does not carry never rides on a verified connection
      expect(await reason(transport(request({ url: new URL(`https://wrong.swayantra.test:${tlsPort}/`), hostname: 'wrong.swayantra.test' })))).toBe('tls-error');
      expect(await conn()).toBe(first);
      // a cut answer, a bodiless read and a timeout each close the socket they used
      let current = first;
      for (const cut of [{ path: '/big', maxBodyBytes: 10 }, { path: '/big', maxBodyBytes: 0 }, { path: '/slow', maxBodyBytes: 1024, timeoutMs: 150 }]) {
        const r = await transport(request({ url: new URL(`https://${NAME}:${tlsPort}${cut.path}`), maxBodyBytes: cut.maxBodyBytes, ...(cut.timeoutMs ? { timeoutMs: cut.timeoutMs } : {}) })).catch((e: TransportError) => e);
        if (r instanceof TransportError) expect({ cut, r: r.reason }).toEqual({ cut, r: 'timeout' });
        else expect({ cut, used: Number(r.headers['x-conn']), cutOrEmpty: r.truncated || r.body.byteLength === 0 }).toEqual({ cut, used: current, cutOrEmpty: true });
        const next = await conn();
        expect({ cut, reused: next === current }).toEqual({ cut, reused: false });
        current = next;
        expect(await conn()).toBe(current);
      }
      // without keepAlive, every request opens its own connection
      const plain = createPinnedTransport({ ca: cert, env: {} });
      const a = Number((await plain(request({ url }))).headers['x-conn']);
      const b = Number((await plain(request({ url }))).headers['x-conn']);
      expect(a).not.toBe(b);
    });

    it('keepAlive: a call longer than the idle limit completes, and an idle socket is closed after it', async () => {
      const transport = createPinnedTransport({ ca: cert, env: {}, keepAlive: { idleMs: 150 } });
      const late = await transport(request({ url: new URL(`https://${NAME}:${tlsPort}/delay`) }));
      expect({ status: late.status, body: new TextDecoder().decode(late.body) }).toEqual({ status: 200, body: 'late' });
      const used = Number(late.headers['x-conn']);
      expect(Number((await transport(request({ url: new URL(`https://${NAME}:${tlsPort}/k`) }))).headers['x-conn'])).toBe(used);
      await Bun.sleep(500);
      expect(Number((await transport(request({ url: new URL(`https://${NAME}:${tlsPort}/k`) }))).headers['x-conn'])).not.toBe(used);
    });

    it('keepAlive: the vetted address is part of the key, so a socket is never reused for another address', async () => {
      const dual = https.createServer({ key: fs.readFileSync(path.join(dir, 'key.pem')), cert }, echo);
      trackConnections(dual);
      let port = 0;
      try {
        port = await listen(dual, '::');
      } catch {
        console.warn('destination-pin.test.ts: no dual-stack listener on this host; the address-key case not run');
        return;
      }
      try {
        const transport = createPinnedTransport({ ca: cert, env: {}, keepAlive: true });
        const at = async (address: string, family: 4 | 6) => Number((await transport(request({ url: new URL(`https://${NAME}:${port}/a`), address, family }))).headers['x-conn']);
        let v6 = 0;
        try {
          v6 = await at('::1', 6);
        } catch {
          console.warn('destination-pin.test.ts: no ::1 on this host; the address-key case not run');
          return;
        }
        const v4 = await at('127.0.0.1', 4);
        expect(v4).not.toBe(v6);
        expect([await at('::1', 6), await at('127.0.0.1', 4)]).toEqual([v6, v4]);
      } finally {
        dual.closeAllConnections?.();
        await new Promise<void>((r) => dual.close(() => r()));
      }
    });

    it('connects to an IPv6 address when given one', async () => {
      const v6 = https.createServer({ key: fs.readFileSync(path.join(dir, 'key.pem')), cert }, echo);
      let port = 0;
      try {
        port = await listen(v6, '::1');
      } catch {
        console.warn('destination-pin.test.ts: no ::1 on this host; IPv6 case not run');
        return;
      }
      try {
        const res = await createPinnedTransport({ ca: cert, env: {} })(request({ url: new URL(`https://${NAME}:${port}/v6`), address: '::1', family: 6 }));
        expect(json(res.body)).toMatchObject({ url: '/v6', host: `${NAME}:${port}`, sni: NAME });
      } finally {
        v6.closeAllConnections?.();
        await new Promise<void>((r) => v6.close(() => r()));
      }
    });
  });
}
