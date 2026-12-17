/**
 * The hook's HTTP client.
 *
 * Why not `fetch`: Bun's `fetch` takes its proxy from `HTTPS_PROXY`,
 * `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY` in the environment, which a cloned
 * repository's runtime settings (`.claude/settings.json` `env`, a Cursor
 * `sessionStart` hook's `env`) can set for every later hook. Removing them
 * from `process.env` at run time does not stop it, `proxy: ''` does not
 * either, and `NO_PROXY` set by the environment overrides an explicit
 * `proxy` option (probed on Bun 1.4.2). Through a dead proxy every call would
 * be a `transport` failure and go to offline mode, and on a plain-http url a
 * proxy could answer any decision.
 *
 * So the hook sends its requests with `node:https` and `node:http`
 * (`directFetch`): `agent: false` (a fresh connection, no shared agent), the
 * trusted roots passed explicitly as `ca` with `rejectUnauthorized: true`, no
 * redirect following (node never follows one), and its own deadline over the
 * whole exchange. Bun's `node:http` client reads no proxy variable, and an
 * explicit `ca` is not weakened by `NODE_TLS_REJECT_UNAUTHORIZED=0`,
 * `NODE_EXTRA_CA_CERTS` or `SSL_CERT_FILE` (`test/hook-spawn.test.ts` runs
 * the compiled binary with all of them set).
 *
 * The only proxy is the configuration file's `proxy` (`./config.ts`): an
 * `http://host:port` CONNECT proxy for an https control plane
 * (`tunnelFetch`). The hook opens the tunnel itself (`node:net`), runs TLS to
 * the control plane inside it with the same explicit roots and host check
 * (the proxy sees only ciphertext and can only carry or block the call), and
 * speaks HTTP/1.1 over it with `connection: close`.
 *
 * Both return a fetch-shaped answer (`status`, `headers`, `text()`), so
 * `./transport.ts` and its tests can still pass a fake `fetch`. A reply body
 * larger than `maxBodyBytes` is cut there (the transport then finds no
 * decision in it). Node's own errors (`ECONNREFUSED`, `ENOTFOUND`, TLS codes)
 * carry their `code`, and a deadline is a `TimeoutError`, which
 * `describeTransportError` reads.
 *
 * Import rule: part of the hook graph (`scripts/lint-hook-imports.mjs`):
 * node built-ins only.
 */
import * as http from 'node:http';
import type * as https from 'node:https';
import type * as tls from 'node:tls';

/** What the transport passes: `fetch`'s init, plus Bun's `tls` options it sets explicitly. */
export interface HookRequestInit {
  method?: string;
  headers?: Record<string, string> | Headers;
  body?: string | null;
  signal?: AbortSignal | null;
  redirect?: string;
  tls?: { rejectUnauthorized?: boolean; ca?: string[] };
}

/** The part of a `Response` the transport reads. */
export interface HookResponse {
  status: number;
  headers: Headers;
  text(): Promise<string>;
}

export type HookFetch = (url: string, init: HookRequestInit) => Promise<HookResponse>;

/** The largest reply read in full (the transport refuses larger ones as no decision). */
export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024 + 1;
/** The largest response head (status line and headers) accepted from a tunnelled reply or a proxy. */
export const MAX_HEAD_BYTES = 64 * 1024;

const timeoutError = () => Object.assign(new Error('the request timed out'), { name: 'TimeoutError', code: 'ETIMEDOUT' });

function headerRecord(h: HookRequestInit['headers']): Record<string, string> {
  if (!h) return {};
  if (h instanceof Headers) { const o: Record<string, string> = {}; h.forEach((v, k) => { o[k] = v; }); return o; }
  return { ...h };
}

function toHeaders(raw: http.IncomingHttpHeaders | Record<string, string | string[]>): Headers {
  const out = new Headers();
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined) continue;
    for (const one of Array.isArray(v) ? v : [v]) {
      try { out.append(k, String(one)); } catch { /* a header value fetch would refuse: drop it */ }
    }
  }
  return out;
}

function answer(status: number, headers: Headers, body: Buffer): HookResponse {
  const text = body.toString('utf8');
  return { status, headers, text: async () => text };
}

/** The host for `node:net` and `node:tls`: the hostname without IPv6 brackets. */
function bareHost(u: URL): string {
  return u.hostname.startsWith('[') && u.hostname.endsWith(']') ? u.hostname.slice(1, -1) : u.hostname;
}

function portOf(u: URL): number {
  return u.port ? Number(u.port) : u.protocol === 'https:' ? 443 : 80;
}

/** Run `start` under the init's abort signal; settle once. */
function guarded<T>(signal: AbortSignal | null | undefined, start: (settle: { resolve: (v: T) => void; reject: (e: unknown) => void; onAbort: (fn: () => void) => void }) => void): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let done = false;
    const cleanups: Array<() => void> = [];
    const finish = () => { done = true; for (const c of cleanups) { try { c(); } catch { /* best effort */ } } };
    const settle = {
      resolve: (v: T) => { if (!done) { finish(); resolve(v); } },
      reject: (e: unknown) => { if (!done) { finish(); reject(e); } },
      onAbort: (fn: () => void) => { cleanups.push(fn); },
    };
    if (signal) {
      if (signal.aborted) { reject(timeoutError()); return; }
      const onAbort = () => settle.reject(timeoutError());
      signal.addEventListener('abort', onAbort, { once: true });
      cleanups.push(() => signal.removeEventListener('abort', onAbort));
    }
    try { start(settle); } catch (err) { settle.reject(err); }
  });
}

/** A request straight to the origin over `node:https` / `node:http`; no proxy, whatever the environment says. */
export function directFetch(opts: { maxBodyBytes?: number } = {}): HookFetch {
  const max = opts.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  return (url, init) => guarded<HookResponse>(init.signal, ({ resolve, reject, onAbort }) => {
    const u = new URL(url);
    const secure = u.protocol === 'https:';
    if (!secure && u.protocol !== 'http:') throw new Error(`unsupported protocol ${u.protocol}`);
    const body = init.body ?? null;
    const headers = headerRecord(init.headers);
    if (body !== null) headers['content-length'] = String(Buffer.byteLength(body));
    const options: https.RequestOptions = { method: init.method ?? 'GET', host: bareHost(u), port: portOf(u), path: `${u.pathname}${u.search}`, headers, agent: false };
    if (secure) Object.assign(options, { ca: init.tls?.ca, rejectUnauthorized: init.tls?.rejectUnauthorized !== false });
    const req = (secure ? require('node:https') as typeof https : http).request(options, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (c: Buffer) => {
        if (size > max) return;
        chunks.push(c);
        size += c.length;
        if (size > max) res.destroy();
      });
      const end = () => resolve(answer(res.statusCode ?? 0, toHeaders(res.headers), Buffer.concat(chunks).subarray(0, max)));
      res.on('end', end);
      res.on('close', () => (size > max ? end() : undefined));
      res.on('error', (e) => reject(e));
    });
    onAbort(() => req.destroy());
    req.on('error', (e) => reject(e));
    req.end(body ?? undefined);
  });
}

/** Decode a chunked body; null when it is malformed or incomplete. */
export function decodeChunked(buf: Buffer): Buffer | null {
  const parts: Buffer[] = [];
  let at = 0;
  for (;;) {
    const eol = buf.indexOf('\r\n', at);
    if (eol < 0) return null;
    const size = parseInt(buf.subarray(at, eol).toString('latin1').split(';')[0]!.trim(), 16);
    if (!Number.isFinite(size) || size < 0) return null;
    at = eol + 2;
    if (size === 0) return Buffer.concat(parts);
    if (at + size + 2 > buf.length) return null;
    parts.push(buf.subarray(at, at + size));
    at += size + 2;
  }
}

/** Split an HTTP/1.x response into its status, headers and raw body; null when the head is not one. */
export function parseResponseHead(buf: Buffer): { status: number; headers: Record<string, string[]>; body: Buffer } | null {
  const end = buf.indexOf('\r\n\r\n');
  if (end < 0 || end > MAX_HEAD_BYTES) return null;
  const lines = buf.subarray(0, end).toString('latin1').split('\r\n');
  const m = /^HTTP\/1\.[01] (\d{3})(?: .*)?$/.exec(lines[0] ?? '');
  if (!m) return null;
  const headers: Record<string, string[]> = {};
  for (const line of lines.slice(1)) {
    const i = line.indexOf(':');
    if (i <= 0) return null;
    const k = line.slice(0, i).trim().toLowerCase();
    (headers[k] ??= []).push(line.slice(i + 1).trim());
  }
  return { status: Number(m[1]), headers, body: buf.subarray(end + 4) };
}

/**
 * The body of a tunnelled reply, by its framing: `framed` when a length or
 * chunked encoding says where it ends (so it can be answered before the
 * connection closes); `body` null while it is incomplete.
 */
export function responseBody(head: { status: number; headers: Record<string, string[]>; body: Buffer }): { framed: boolean; body: Buffer | null } {
  if (head.status === 204 || head.status === 304) return { framed: true, body: Buffer.alloc(0) };
  const te = (head.headers['transfer-encoding'] ?? []).join(',').toLowerCase();
  if (te.includes('chunked')) return { framed: true, body: decodeChunked(head.body) };
  const cl = head.headers['content-length']?.[0];
  if (cl !== undefined) {
    const n = Number(cl);
    if (!Number.isSafeInteger(n) || n < 0 || head.body.length < n) return { framed: true, body: null };
    return { framed: true, body: head.body.subarray(0, n) };
  }
  return { framed: false, body: head.body }; // `connection: close`: the body runs to the end of the stream
}

/**
 * A request to an https origin through the configured CONNECT proxy: the
 * tunnel, then TLS to the origin inside it (explicit roots, the origin's host
 * checked), then HTTP/1.1 with `connection: close`. The environment plays no
 * part.
 */
export function tunnelFetch(proxyOrigin: string, opts: { maxBodyBytes?: number } = {}): HookFetch {
  const proxy = new URL(proxyOrigin);
  const max = opts.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  return (url, init) => guarded<HookResponse>(init.signal, ({ resolve, reject, onAbort }) => {
    const u = new URL(url);
    if (u.protocol !== 'https:') throw new Error('the proxy carries only an https url');
    const host = bareHost(u);
    const port = portOf(u);
    const authority = `${u.hostname}:${port}`;
    const net = require('node:net') as typeof import('node:net');
    const tls = require('node:tls') as typeof import('node:tls');
    const raw = net.connect({ host: bareHost(proxy), port: portOf(proxy) });
    let secure: tls.TLSSocket | null = null;
    onAbort(() => { raw.destroy(); secure?.destroy(); });
    raw.on('error', (e) => reject(e));
    raw.once('connect', () => raw.write(`CONNECT ${authority} HTTP/1.1\r\nhost: ${authority}\r\n\r\n`));
    let head = Buffer.alloc(0);
    const onProxyData = (c: Buffer) => {
      head = Buffer.concat([head, c]);
      const end = head.indexOf('\r\n\r\n');
      if (end < 0) { if (head.length > MAX_HEAD_BYTES) reject(Object.assign(new Error('the proxy answered no HTTP response'), { code: 'EPROXY' })); return; }
      raw.off('data', onProxyData);
      raw.pause();
      const parsed = parseResponseHead(head);
      if (!parsed || parsed.status < 200 || parsed.status > 299) {
        reject(Object.assign(new Error(`the proxy refused the tunnel${parsed ? ` (HTTP ${parsed.status})` : ''}`), { code: 'EPROXY' }));
        raw.destroy();
        return;
      }
      // Bytes after the proxy's answer already belong to the TLS stream.
      if (parsed.body.length) raw.unshift(parsed.body);
      const t = tls.connect({ socket: raw, host, servername: net.isIP(host) ? undefined : host, ca: init.tls?.ca, rejectUnauthorized: init.tls?.rejectUnauthorized !== false, ALPNProtocols: ['http/1.1'] });
      secure = t;
      t.on('error', (e: Error) => reject(e));
      t.once('secureConnect', () => {
        const body = init.body ?? null;
        const headers = headerRecord(init.headers);
        delete headers.connection;
        delete headers['content-length'];
        delete headers.host;
        const lines = [`${init.method ?? 'GET'} ${u.pathname}${u.search} HTTP/1.1`, `host: ${u.host}`, 'connection: close'];
        for (const [k, v] of Object.entries(headers)) if (!/[\r\n]/.test(`${k}${v}`)) lines.push(`${k}: ${v}`);
        if (body !== null) lines.push(`content-length: ${Buffer.byteLength(body)}`);
        t.write(`${lines.join('\r\n')}\r\n\r\n`);
        if (body !== null) t.write(body);
        const chunks: Buffer[] = [];
        let size = 0;
        /** The answer once the reply is complete (by its framing, or at `closed`); null while it is not. */
        const complete = (closed: boolean): HookResponse | null => {
          const parsed = parseResponseHead(Buffer.concat(chunks));
          if (!parsed) return null;
          const b = responseBody(parsed);
          if (!b.body || (!b.framed && !closed)) return null;
          return answer(parsed.status, toHeaders(parsed.headers), b.body.subarray(0, max));
        };
        t.on('data', (c: Buffer) => {
          chunks.push(c);
          size += c.length;
          if (size > max + MAX_HEAD_BYTES) { t.destroy(); return; }
          const done = complete(false);
          if (done) { resolve(done); t.destroy(); }
        });
        t.on('close', () => {
          const done = complete(true);
          if (done) resolve(done);
          else reject(Object.assign(new Error('the reply through the proxy was cut off'), { code: 'ECONNRESET' }));
        });
      });
    };
    raw.on('data', onProxyData);
  });
}

/** The client for a configuration: through its `proxy` when it names one, else straight to the origin. */
export function hookFetch(proxy: string | null | undefined, opts: { maxBodyBytes?: number } = {}): HookFetch {
  return proxy ? tunnelFetch(proxy, opts) : directFetch(opts);
}
