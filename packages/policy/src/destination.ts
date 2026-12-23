/**
 * Outbound destination guard ("Outbound destination guard against
 * SSRF").
 *
 * `checkDestination(url, opts)` decides whether a tenant-set URL may be
 * fetched: https only (http only behind an explicit caller switch), no
 * credentials in the URL, no local, metadata or single-label names, and every
 * address the name resolves to must be public (`classifyAddress` in
 * ./address, the one address list this package keeps). The name is resolved
 * as an absolute name, so the host's search domains never apply.
 *
 * `guardedFetch(url, init, opts)` sends a request through that check. It pins
 * the connection to a vetted address (the TLS name check and SNI still use the
 * original name), also through an operator's HTTPS proxy, follows redirects by
 * hand with the check re-run on every hop, and reports failures as fixed
 * reasons, never a raw error message.
 *
 * This module imports `node:` modules, so it is the subpath export
 * `@swayantra/policy/destination` and is not re-exported from the package's
 * main entry (which stays usable by the compiled hook and the browser).
 *
 * Open package (Apache-2.0): nothing here imports tenant or database code.
 */
import { lookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { cidrContains, classifyAddress, ipFamily, parseCidr, type AddressClass, type ParsedCidr } from './address';

// ---------------------------------------------------------------------------
// Types and fixed reasons
// ---------------------------------------------------------------------------

/** Why `checkDestination` refused a URL. Fixed strings; safe to show a tenant and to store. */
export type DestinationRefusal =
  | 'destination-scheme' // not an absolute https URL (http without the switch, another scheme, or not a URL)
  | 'destination-credentials' // user or password in the URL
  | 'destination-name' // localhost, *.localhost, *.local, *.internal, a metadata name, a single-label name, or an empty host
  | 'destination-private' // private, CGNAT, loopback or link-local address
  | 'destination-metadata' // a cloud metadata or platform address
  | 'destination-reserved' // unspecified, multicast, documentation or any other special-purpose address
  | 'destination-unresolvable'; // the name did not resolve (or resolution timed out)

/** Why a `guardedFetch` did not produce an answer. Fixed strings; no upstream text ever passes through. */
export type GuardedFetchReason = DestinationRefusal | 'timeout' | 'unreachable' | 'tls-error' | 'redirect-cross-origin' | 'redirect-limit';

export const DESTINATION_REFUSALS: readonly DestinationRefusal[] = ['destination-scheme', 'destination-credentials', 'destination-name', 'destination-private', 'destination-metadata', 'destination-reserved', 'destination-unresolvable'];
export const GUARDED_FETCH_REASONS: readonly GuardedFetchReason[] = [...DESTINATION_REFUSALS, 'timeout', 'unreachable', 'tls-error', 'redirect-cross-origin', 'redirect-limit'];

export interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}

/** Resolves a host name to every address it has (A and AAAA). Injectable for tests. */
export type Resolver = (hostname: string) => Promise<ReadonlyArray<{ address: string; family?: number }>>;

/** The system lookup the default resolver calls (`lookup` from `node:dns/promises`). Injectable for tests. */
export type SystemLookup = (hostname: string, options: { all: true; verbatim: true }) => Promise<ReadonlyArray<{ address: string; family?: number }>>;

/**
 * Private destinations for dedicated and air-gapped installs only. The caller
 * (the `outboundOptions`) decides when to pass it, from operator
 * environment variables under a licensed deployment; nothing a tenant sets can
 * reach it. A listed host suffix lifts only the name refusal; the resolved
 * addresses must still be public or inside a listed CIDR. Only `private` and
 * `cgnat` addresses can be lifted.
 */
export interface AllowPrivate {
  cidrs: readonly string[];
  hostSuffixes: readonly string[];
}

export interface DestinationOptions {
  /** Allow `http:` as well as `https:`. Only a dev or test switch may set this. */
  allowHttp?: boolean;
  /** Operator-only allowlist for dedicated and air-gapped installs. */
  allowPrivate?: AllowPrivate | null;
  /**
   * Name resolution; default `lookup(host, { all: true, verbatim: true })`
   * from `node:dns/promises`, for the absolute name (`host.`), so the host's
   * search domains never apply. A name under an operator-listed suffix is
   * looked up as written (a dedicated install may rely on its search domains).
   */
  resolve?: Resolver;
  /** The system lookup behind the default resolver (tests). Ignored when `resolve` is set. */
  lookup?: SystemLookup;
  /** Upper bound on name resolution, in milliseconds (default 10 000). */
  timeoutMs?: number;
}

export type DestinationCheck =
  | { ok: true; url: URL; hostname: string; addresses: ResolvedAddress[] }
  | { ok: false; reason: DestinationRefusal };

// ---------------------------------------------------------------------------
// checkDestination
// ---------------------------------------------------------------------------

const DEFAULT_RESOLVE_TIMEOUT_MS = 10_000;

/** Names refused before any lookup; the last two are never lifted by an allowlist. */
const NEVER_LIFTED_NAMES = new Set(['metadata.google.internal', 'metadata.goog']);

function isRefusedName(host: string): boolean {
  return host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal') || NEVER_LIFTED_NAMES.has(host);
}

/** Address classes an operator allowlist may lift. Everything else stays refused even when listed. */
const LIFTABLE: ReadonlySet<AddressClass> = new Set<AddressClass>(['private', 'cgnat']);

function reasonFor(cls: Exclude<AddressClass, 'public'>): DestinationRefusal {
  switch (cls) {
    case 'metadata':
      return 'destination-metadata';
    case 'private':
    case 'cgnat':
    case 'loopback':
    case 'link-local':
      return 'destination-private';
    default:
      return 'destination-reserved';
  }
}

const SEVERITY: Record<DestinationRefusal, number> = { 'destination-metadata': 3, 'destination-private': 2, 'destination-reserved': 1, 'destination-scheme': 0, 'destination-credentials': 0, 'destination-name': 0, 'destination-unresolvable': 0 };

/** The host name as the guard and the transport use it: lowercase, no IPv6 brackets, no trailing dot. */
export function destinationHostname(url: URL): string {
  let h = url.hostname.toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  return h.replace(/\.+$/, '');
}

interface CompiledAllow {
  cidrs: ParsedCidr[];
  suffixes: string[];
}

function compileAllow(allow: AllowPrivate | null | undefined): CompiledAllow {
  if (!allow) return { cidrs: [], suffixes: [] };
  const cidrs = (allow.cidrs ?? []).map((c) => parseCidr(c)).filter((c): c is ParsedCidr => c !== null);
  const suffixes = (allow.hostSuffixes ?? [])
    .map((s) => String(s).trim().toLowerCase().replace(/^\*?\.+/, '').replace(/\.+$/, ''))
    .filter((s) => s.length > 0);
  return { cidrs, suffixes };
}

function suffixListed(host: string, allow: CompiledAllow): boolean {
  return allow.suffixes.some((s) => host === s || host.endsWith(`.${s}`));
}

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('timeout')), Math.max(0, ms));
    p.then(
      (v) => { clearTimeout(timer); resolve(v); },
      (e) => { clearTimeout(timer); reject(e); },
    );
  });
}

/** The name with exactly one trailing dot: an absolute name, which no search domain is appended to. */
export function absoluteName(hostname: string): string {
  return `${hostname.replace(/\.+$/, '')}.`;
}

/**
 * A resolver over the system lookup: every address, in the resolver's order.
 * By default it looks up the absolute name, so a name never picks up the
 * host's search domains (in a compose network or a Kubernetes pod, `postgres`
 * or `kubernetes.default.svc` would otherwise reach internal services, and
 * the refusal reason would tell a tenant which internal names exist).
 * `asWritten` keeps the name as given, for operator-listed suffixes only.
 */
export function createSystemResolver(lookupFn: SystemLookup = lookup, opts: { asWritten?: boolean } = {}): Resolver {
  return (hostname) => lookupFn(opts.asWritten ? hostname : absoluteName(hostname), { all: true, verbatim: true });
}

/** The default resolver: the system lookup of the absolute name. */
export const systemResolver: Resolver = createSystemResolver();
const listedSystemResolver: Resolver = createSystemResolver(lookup, { asWritten: true });

function vet(answers: ReadonlyArray<{ address: string; family?: number }>, url: URL, hostname: string, allow: CompiledAllow): DestinationCheck {
  if (!answers.length) return { ok: false, reason: 'destination-unresolvable' };
  const vetted: ResolvedAddress[] = [];
  let refusal: DestinationRefusal | null = null;
  for (const a of answers) {
    const address = typeof a?.address === 'string' ? a.address.trim().toLowerCase() : '';
    const family = ipFamily(address);
    const cls = family ? classifyAddress(address) : 'reserved';
    if (family && (cls === 'public' || (LIFTABLE.has(cls) && allow.cidrs.some((c) => cidrContains(c, address))))) {
      vetted.push({ address, family });
      continue;
    }
    const r = reasonFor(cls as Exclude<AddressClass, 'public'>);
    if (!refusal || SEVERITY[r] > SEVERITY[refusal]) refusal = r;
  }
  // One refused answer refuses the name, so a mixed answer cannot pick an internal address later.
  if (refusal) return { ok: false, reason: refusal };
  return { ok: true, url, hostname, addresses: vetted };
}

/**
 * Decide whether `input` may be fetched. Never throws.
 *
 * - https only; http only when `opts.allowHttp` is true;
 * - no credentials in the URL;
 * - after removing a trailing dot, `localhost`, `*.localhost`, `*.local`,
 *   `*.internal`, `metadata.google.internal` and `metadata.goog` are refused
 *   before any lookup, unless a suffix in `opts.allowPrivate.hostSuffixes`
 *   matches (the two metadata names are never lifted);
 * - an IP-literal host is classified directly (the URL parser has already
 *   turned decimal, octal and hex IPv4 forms into dotted form);
 * - a single-label name (`postgres`, `metadata`, `kubernetes`) is refused
 *   before any lookup, unless a listed suffix matches: no public endpoint has
 *   one, and only search domains or local name tables would resolve it;
 * - otherwise the name is resolved (the default resolver looks up the
 *   absolute name), and every answer must be public or, with `allowPrivate`,
 *   a private or CGNAT address inside a listed CIDR.
 */
export async function checkDestination(input: string | URL, opts: DestinationOptions = {}): Promise<DestinationCheck> {
  let url: URL;
  try {
    url = new URL(String(input));
  } catch {
    return { ok: false, reason: 'destination-scheme' };
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && opts.allowHttp === true)) return { ok: false, reason: 'destination-scheme' };
  if (url.username || url.password) return { ok: false, reason: 'destination-credentials' };
  const hostname = destinationHostname(url);
  if (!hostname) return { ok: false, reason: 'destination-name' };
  const allow = compileAllow(opts.allowPrivate);
  const family = ipFamily(hostname);
  if (family) return vet([{ address: hostname, family }], url, hostname, allow);
  const listed = suffixListed(hostname, allow);
  if (isRefusedName(hostname) && (NEVER_LIFTED_NAMES.has(hostname) || !listed)) return { ok: false, reason: 'destination-name' };
  if (!hostname.includes('.') && !listed) return { ok: false, reason: 'destination-name' };
  const resolver = opts.resolve ?? (opts.lookup ? createSystemResolver(opts.lookup, { asWritten: listed }) : listed ? listedSystemResolver : systemResolver);
  let answers: ReadonlyArray<{ address: string; family?: number }>;
  try {
    answers = await withTimeout(Promise.resolve().then(() => resolver(hostname)), opts.timeoutMs ?? DEFAULT_RESOLVE_TIMEOUT_MS);
  } catch {
    return { ok: false, reason: 'destination-unresolvable' };
  }
  return vet(Array.isArray(answers) ? answers : [], url, hostname, allow);
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/** What a transport is asked to send: connect to `address`, speak to `hostname`. */
export interface TransportRequest {
  /** The URL being requested; its path and query are sent. */
  url: URL;
  /** The original host name: used for the Host header, TLS SNI and the certificate check. */
  hostname: string;
  /** The vetted address the connection must go to. */
  address: string;
  family: 4 | 6;
  method: string;
  headers: Record<string, string>;
  body: Uint8Array | null;
  timeoutMs: number;
  /** Read at most this many body bytes; 0 means do not read the body. */
  maxBodyBytes: number;
}

export interface TransportResponse {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
  truncated: boolean;
}

export type Transport = (req: TransportRequest) => Promise<TransportResponse>;

/**
 * A transport failure with a fixed reason. Any other error a transport throws
 * becomes `unreachable`; its message is never passed on.
 *
 * `connectFailed` marks an `unreachable` that happened before any byte of the
 * request reached the destination (the connection, or the proxy's tunnel to
 * the address, was never opened). Only such a failure lets `guardedFetch`
 * try the next vetted address, so a request is never sent twice.
 */
export class TransportError extends Error {
  readonly connectFailed: boolean;
  /** Certain that nothing of the request was sent: never connected, or the certificate was refused before the request was written. */
  readonly notSent: boolean;
  constructor(readonly reason: 'timeout' | 'unreachable' | 'tls-error', opts: { connectFailed?: boolean; notSent?: boolean } = {}) {
    super(reason);
    this.name = 'TransportError';
    this.connectFailed = reason === 'unreachable' && opts.connectFailed === true;
    this.notSent = this.connectFailed || opts.notSent === true;
  }
}

/** Socket errors raised while connecting: no connection, so nothing was sent. */
const CONNECT_ERROR_CODES = new Set(['ECONNREFUSED', 'ENETUNREACH', 'EHOSTUNREACH', 'ENETDOWN', 'EHOSTDOWN', 'EADDRNOTAVAIL', 'EAFNOSUPPORT']);

/** OpenSSL verify results and TLS error codes Node and Bun put on `err.code`. */
const TLS_ERROR_CODES = new Set([
  'CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'CERT_REJECTED', 'CERT_REVOKED', 'CERT_SIGNATURE_FAILURE', 'CERT_UNTRUSTED',
  'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'HOSTNAME_MISMATCH', 'INVALID_CA', 'INVALID_PURPOSE',
  'UNABLE_TO_GET_ISSUER_CERT', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNABLE_TO_DECRYPT_CERT_SIGNATURE',
  'ERR_TLS_CERT_ALTNAME_INVALID', 'ERR_TLS_HANDSHAKE_TIMEOUT', 'EPROTO',
]);

function transportFailure(err: unknown): TransportError {
  if (err instanceof TransportError) return err;
  const code = (err as { code?: unknown } | null)?.code;
  if (typeof code === 'string') {
    // A refused certificate ends the handshake, before the request is written. Any other TLS error (EPROTO, ERR_SSL_*)
    // can also end a connection that already carried it.
    if (TLS_ERROR_CODES.has(code) && code !== 'EPROTO') return new TransportError('tls-error', { notSent: true });
    if (code.startsWith('ERR_TLS_') || code.startsWith('ERR_SSL_') || code === 'EPROTO') return new TransportError('tls-error');
    if (code === 'ETIMEDOUT') return new TransportError('timeout');
    if (CONNECT_ERROR_CODES.has(code)) return new TransportError('unreachable', { connectFailed: true });
  }
  return new TransportError('unreachable');
}

function effectivePort(url: URL): number {
  if (url.port) return Number(url.port);
  return url.protocol === 'https:' ? 443 : 80;
}

function bracket(host: string): string {
  return host.includes(':') ? `[${host}]` : host;
}

/** Whether `NO_PROXY` exempts this host (comma or space separated; `*`, `name`, `.name`, `*.name`, `name:port`, `[v6]:port`). */
export function noProxyMatches(list: string | undefined, hostname: string, port: number): boolean {
  if (!list) return false;
  for (const raw of list.split(/[\s,]+/)) {
    let entry = raw.trim().toLowerCase();
    if (!entry) continue;
    if (entry === '*') return true;
    let entryPort: number | null = null;
    if (entry.startsWith('[')) {
      const close = entry.indexOf(']');
      if (close < 0) continue;
      const rest = entry.slice(close + 1);
      entry = entry.slice(1, close);
      if (rest.startsWith(':') && /^\d+$/.test(rest.slice(1))) entryPort = Number(rest.slice(1));
    } else if ((entry.match(/:/g) ?? []).length === 1) {
      const [h, p] = entry.split(':') as [string, string];
      if (!/^\d+$/.test(p)) continue;
      entry = h;
      entryPort = Number(p);
    }
    entry = entry.replace(/^\*?\.+/, '').replace(/\.+$/, '');
    if (!entry) continue;
    if (entryPort !== null && entryPort !== port) continue;
    if (hostname === entry || hostname.endsWith(`.${entry}`)) return true;
  }
  return false;
}

/** The proxy for this request from the environment, `null` for none, or `invalid` (unparsable or not an http:// proxy). */
function proxyFor(env: Record<string, string | undefined>, url: URL, hostname: string, port: number): URL | null | 'invalid' {
  const raw = url.protocol === 'https:' ? env.HTTPS_PROXY ?? env.https_proxy : env.HTTP_PROXY ?? env.http_proxy;
  if (!raw || !raw.trim()) return null;
  if (noProxyMatches(env.NO_PROXY ?? env.no_proxy, hostname, port)) return null;
  try {
    const p = new URL(raw.includes('://') ? raw.trim() : `http://${raw.trim()}`);
    return p.protocol === 'http:' ? p : 'invalid';
  } catch {
    return 'invalid';
  }
}

export interface PinnedTransportOptions {
  /** Trusted CA certificates in place of the system store (tests, private CAs). */
  ca?: string | Buffer | Array<string | Buffer>;
  /** Where HTTPS_PROXY, HTTP_PROXY and NO_PROXY are read; default `process.env`, read on every request. */
  env?: Record<string, string | undefined>;
  /**
   * Reuse connections (default off: a new connection per request). See
   * `createPinnedTransport`. `true` takes the defaults below.
   */
  keepAlive?: boolean | KeepAliveOptions;
  /**
   * Certificate pinning: called with the peer's certificate (detailed, its `issuerCertificate`
   * chain as the handshake verified it) after the normal chain and name checks pass. A string is a pin mismatch:
   * the connection is refused as `tls-error` and nothing is sent. Absent: no pin check (the default).
   */
  checkPeer?: (cert: tls.PeerCertificate | tls.DetailedPeerCertificate) => string | null;
}

/** The error a failed `checkPeer` raises inside the handshake (a TLS error: the request is never sent). */
export const PIN_MISMATCH_CODE = 'ERR_TLS_PIN_MISMATCH';

function serverIdentityCheck(options: PinnedTransportOptions): { checkServerIdentity?: (host: string, cert: tls.PeerCertificate) => Error | undefined } {
  const check = options.checkPeer;
  if (!check) return {};
  return {
    checkServerIdentity: (host, cert) => {
      const name = tls.checkServerIdentity(host, cert);
      if (name) return name;
      const why = check(cert);
      return why ? Object.assign(new Error(why), { code: PIN_MISMATCH_CODE }) : undefined;
    },
  };
}

export interface KeepAliveOptions {
  /** Sockets per pool key at most (default 16). */
  maxSockets?: number;
  /** Pool keys kept at most; the least recently used one is closed first (default 64). */
  maxPools?: number;
  /** An idle pooled socket is closed after this many milliseconds (default 4 000, under common server keep-alive timeouts). */
  idleMs?: number;
}

const KEEP_ALIVE_DEFAULTS: Required<KeepAliveOptions> = { maxSockets: 16, maxPools: 64, idleMs: 4_000 };

/** Keep-alive agents, one per pool key, least recently used first. */
function createAgentPool(opts: Required<KeepAliveOptions>) {
  const agents = new Map<string, http.Agent>();
  return {
    get(key: string, isHttps: boolean): http.Agent {
      const found = agents.get(key);
      if (found) {
        agents.delete(key);
        agents.set(key, found);
        return found;
      }
      while (agents.size >= opts.maxPools) {
        const oldest = agents.keys().next();
        if (oldest.done) break;
        agents.get(oldest.value)?.destroy();
        agents.delete(oldest.value);
      }
      const agentOptions = { keepAlive: true, maxSockets: opts.maxSockets, maxFreeSockets: opts.maxSockets, timeout: opts.idleMs, scheduling: 'lifo' as const };
      const agent = isHttps ? new https.Agent(agentOptions) : new http.Agent(agentOptions);
      agents.set(key, agent);
      return agent;
    },
  };
}

/**
 * The default transport. It connects to `req.address` (never to the name, so
 * no second lookup can rebind it) and verifies the certificate against
 * `req.hostname`, which is also the SNI and the Host header.
 *
 * When HTTPS_PROXY (HTTP_PROXY for an http URL) is set and NO_PROXY does not
 * match the host, it opens a CONNECT tunnel to the vetted address and port,
 * not the name, and runs TLS over the tunnel with the original name, so the
 * pin holds through the proxy. Only http:// proxies are supported. A proxy
 * that refuses the tunnel (for example one that accepts only names) makes the
 * send fail with `unreachable`.
 *
 * With `keepAlive`, a direct connection is kept open for the next request
 * with the same pool key: scheme, original name, vetted address and port. A
 * pooled socket is therefore only ever handed a request for the name its
 * certificate was verified against and for the address the guard vetted for
 * that request; a name that now resolves elsewhere gets another key, and one
 * that resolves inside is refused by the guard before any transport runs. A
 * socket goes back to the pool only after a complete answer: one cut at
 * `maxBodyBytes`, read with `maxBodyBytes` 0, timed out or failed is closed.
 * A proxy tunnel is never reused. Without `keepAlive` nothing is pooled.
 */
export function createPinnedTransport(options: PinnedTransportOptions = {}): Transport {
  const pool = options.keepAlive ? createAgentPool({ ...KEEP_ALIVE_DEFAULTS, ...(typeof options.keepAlive === 'object' ? options.keepAlive : {}) }) : null;
  return (req) =>
    new Promise<TransportResponse>((resolve, reject) => {
      const env = options.env ?? process.env;
      const isHttps = req.url.protocol === 'https:';
      const port = effectivePort(req.url);
      const nameIsIp = ipFamily(req.hostname) !== 0;
      const hostHeader = bracket(req.hostname) + (req.url.port ? `:${req.url.port}` : '');
      const path = `${req.url.pathname || '/'}${req.url.search}`;
      const headers: Record<string, string> = { ...req.headers, host: hostHeader };
      if (req.body) headers['content-length'] = String(req.body.byteLength);
      const tlsName = nameIsIp ? {} : { servername: req.hostname };
      const ca = { ...(options.ca !== undefined ? { ca: options.ca } : {}), ...serverIdentityCheck(options) };

      const open: Array<{ destroy: () => void }> = [];
      let settled = false;
      // `release`: a complete answer on a pooled connection leaves the socket to its agent.
      const finish = (fn: () => void, release = false) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        fn();
        if (release) return;
        for (const o of open) {
          try { o.destroy(); } catch { /* already closed */ }
        }
      };
      const fail = (err: unknown) => finish(() => reject(transportFailure(err)));
      const timer = setTimeout(() => fail(new TransportError('timeout')), Math.max(1, req.timeoutMs));

      const onResponse = (res: http.IncomingMessage) => {
        open.push(res);
        const status = res.statusCode ?? 0;
        const resHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) if (v !== undefined) resHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
        const max = Math.max(0, Math.floor(req.maxBodyBytes));
        if (max === 0) return finish(() => resolve({ status, headers: resHeaders, body: new Uint8Array(0), truncated: false }));
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          const room = max - size;
          if (chunk.length >= room) {
            chunks.push(chunk.subarray(0, room));
            size += room;
            const truncated = chunk.length > room;
            if (truncated) return finish(() => resolve({ status, headers: resHeaders, body: new Uint8Array(Buffer.concat(chunks)), truncated: true }));
            return;
          }
          chunks.push(chunk);
          size += chunk.length;
        });
        res.on('end', () => finish(() => resolve({ status, headers: resHeaders, body: new Uint8Array(Buffer.concat(chunks)), truncated: false }), pooled));
        res.on('error', fail);
        res.on('aborted', () => fail(new TransportError('unreachable')));
      };

      // Set when this request goes out on a pooled direct connection (never through a proxy tunnel).
      let pooled = false;

      // Runs from socket callbacks too: a synchronous throw (an invalid header
      // or method) must become a fixed reason, never an uncaught exception.
      const send = (createConnection?: () => net.Socket) => {
        try {
          const common = { port, method: req.method, path, headers };
          // One agent per scheme, name, vetted address and port: see the doc comment above.
          const agent = !createConnection && pool ? pool.get(`${isHttps ? 'https' : 'http'}|${req.hostname}|${req.address}|${port}`, isHttps) : false;
          pooled = agent !== false;
          const r = createConnection
            ? http.request({ ...common, host: req.hostname, createConnection } as http.RequestOptions, onResponse)
            : isHttps
              ? https.request({ ...common, host: req.address, family: req.family, agent, rejectUnauthorized: true, ...tlsName, ...ca }, onResponse)
              : http.request({ ...common, host: req.address, family: req.family, agent }, onResponse);
          open.push(r);
          r.on('error', fail);
          if (req.body) r.end(Buffer.from(req.body.buffer, req.body.byteOffset, req.body.byteLength));
          else r.end();
        } catch (err) {
          fail(err);
        }
      };

      const proxy = proxyFor(env, req.url, req.hostname, port);
      if (proxy === 'invalid') return fail(new TransportError('unreachable'));
      if (!proxy) return send();

      // CONNECT tunnel to the vetted address, then TLS with the original name.
      let auth = '';
      try {
        if (proxy.username || proxy.password) auth = `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString('base64')}\r\n`;
      } catch {
        return fail(new TransportError('unreachable'));
      }
      const socket = net.connect(proxy.port ? Number(proxy.port) : 80, destinationHostname(proxy));
      open.push(socket);
      const target = `${bracket(req.address)}:${port}`;
      let head = Buffer.alloc(0);
      // Before the tunnel is up nothing of the request has been sent.
      const onProxyError = () => fail(new TransportError('unreachable', { connectFailed: true }));
      socket.on('error', onProxyError);
      socket.on('connect', () => socket.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n${auth}\r\n`));
      const onData = (chunk: Buffer) => {
        head = Buffer.concat([head, chunk]);
        const end = head.indexOf('\r\n\r\n');
        if (end < 0) {
          if (head.length > 16 * 1024) fail(new TransportError('unreachable'));
          return;
        }
        socket.removeListener('data', onData);
        const statusLine = head.subarray(0, head.indexOf('\r\n')).toString('latin1');
        if (!/^HTTP\/1\.[01] 2\d\d(?:\s|$)/.test(statusLine)) return fail(new TransportError('unreachable', { connectFailed: true }));
        socket.pause();
        const rest = head.subarray(end + 4);
        if (rest.length) socket.unshift(rest);
        socket.removeListener('error', onProxyError);
        socket.on('error', fail);
        if (!isHttps) {
          send(() => socket);
          socket.resume(); // the http client does not resume a socket it was handed paused
          return;
        }
        const secure = tls.connect({ socket, rejectUnauthorized: true, ...(nameIsIp ? { host: req.hostname } : tlsName), ...ca });
        open.push(secure);
        secure.on('error', fail);
        secure.once('secureConnect', () => send(() => secure));
      };
      socket.on('data', onData);
    });
}

/** The default transport (system CA store, proxy settings from `process.env`). */
export const pinnedTransport: Transport = createPinnedTransport();

// ---------------------------------------------------------------------------
// guardedFetch
// ---------------------------------------------------------------------------

export interface GuardedRequestInit {
  method?: string;
  headers?: HeadersInit;
  /** A string, bytes, `FormData`, `URLSearchParams` or `Blob`; serialized once and re-sent on a 307/308 hop. */
  body?: BodyInit | null;
}

export interface GuardedFetchOptions extends DestinationOptions {
  /** The transport; default `pinnedTransport`. Injectable for tests. */
  transport?: Transport;
  /** Upper bound on the whole exchange, resolution and every hop included (default 15 000 ms). */
  timeoutMs?: number;
  /** Redirect hops followed at most (default 3); the next one is `redirect-limit`. */
  maxRedirects?: number;
  /** Body bytes returned at most (default 0: no body). Only callers that parse a success body set it. */
  maxBodyBytes?: number;
}

export type GuardedFetchResult =
  | {
      /** The guard passed and the destination answered. Check `status`: a 500 is still `ok: true`. */
      ok: true;
      status: number;
      headers: Record<string, string>;
      /** Null unless `maxBodyBytes` > 0. Never echo it to a tenant or store it. */
      body: Uint8Array | null;
      bodyTruncated: boolean;
      /** The URL that answered (after same-origin redirects). */
      url: string;
    }
  /** `sent` is false only when it is certain that no byte of the request left (refused, unresolved, never connected); absent otherwise. */
  | { ok: false; reason: GuardedFetchReason; sent?: false };

const DEFAULT_FETCH_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_REDIRECTS = 3;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const DROPPED_REQUEST_HEADERS = ['host', 'content-length', 'transfer-encoding', 'connection', 'keep-alive', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'upgrade'];
const BODY_HEADERS = ['content-type', 'content-encoding', 'content-language', 'content-location', 'content-length'];

async function serializeBody(body: BodyInit | null | undefined, headers: Headers): Promise<Uint8Array | null> {
  if (body === null || body === undefined) return null;
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  if (typeof body === 'string') {
    // What fetch sends for a string; Bun's Response does not expose it.
    if (!headers.has('content-type')) headers.set('content-type', 'text/plain;charset=UTF-8');
    return new TextEncoder().encode(body);
  }
  // FormData, URLSearchParams, Blob, a stream: let Response serialize it. Its
  // content-type carries a multipart boundary, so it wins for FormData.
  const r = new Response(body);
  const type = r.headers.get('content-type');
  if (type && (body instanceof FormData || !headers.has('content-type'))) headers.set('content-type', type);
  return new Uint8Array(await r.arrayBuffer());
}

function sameOrigin(a: URL, b: URL): boolean {
  return a.protocol === b.protocol && destinationHostname(a) === destinationHostname(b) && effectivePort(a) === effectivePort(b);
}

function raceDeadline<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new TransportError('timeout')), Math.max(1, ms));
    p.then(
      (v) => { clearTimeout(timer); resolve(v); },
      (e) => { clearTimeout(timer); reject(e); },
    );
  });
}

/**
 * Send a request to a tenant-set destination through the guard.
 *
 * Every hop runs `checkDestination` first and connects to the first vetted
 * address. When that connection cannot be opened (`connectFailed`: refused,
 * no route, a proxy that refuses the tunnel), it tries the next address the
 * same check vetted, in order, within the deadline; it never resolves again
 * for this, and never retries once a request may have been sent. Redirects are never automatic: on a 301/302/303/307/308 with a
 * Location, the next URL is resolved against the current one and checked
 * again; a hop to another origin is `redirect-cross-origin` (the request
 * carries the destination's credential), and more than `maxRedirects` hops is
 * `redirect-limit`. 303, and 301/302 after a POST, continue as a bodiless GET;
 * 307 and 308 re-send the same method and body.
 *
 * Never throws. A failure is a fixed reason; no `err.message` passes through. `sent: false` on a failure says that
 * nothing of the request was sent, so it cannot have taken effect.
 */
export async function guardedFetch(input: string | URL, init: GuardedRequestInit = {}, opts: GuardedFetchOptions = {}): Promise<GuardedFetchResult> {
  const deadline = Date.now() + (opts.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS);
  const transport = opts.transport ?? pinnedTransport;
  const maxRedirects = Math.max(0, opts.maxRedirects ?? DEFAULT_MAX_REDIRECTS);
  const maxBodyBytes = Math.max(0, opts.maxBodyBytes ?? 0);

  let headers: Headers;
  let body: Uint8Array | null;
  try {
    headers = new Headers(init.headers ?? {});
    body = await serializeBody(init.body, headers);
  } catch {
    return { ok: false, reason: 'unreachable', sent: false };
  }
  for (const h of DROPPED_REQUEST_HEADERS) headers.delete(h);
  let method = (init.method ?? 'GET').toUpperCase();

  let current: URL;
  try {
    current = new URL(String(input));
  } catch {
    return { ok: false, reason: 'destination-scheme', sent: false };
  }
  let previous: URL | null = null;
  let hops = 0;
  /** Certain only before the first hop was answered: a redirect is an answer to a request that was sent. */
  const unsent = () => (hops === 0 ? { sent: false as const } : {});
  for (;;) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) return { ok: false, reason: 'timeout', ...unsent() };
    const check = await checkDestination(current, { ...opts, timeoutMs: Math.min(remaining, DEFAULT_RESOLVE_TIMEOUT_MS) });
    if (!check.ok) return { ok: false, reason: check.reason, ...unsent() };
    if (previous && !sameOrigin(previous, check.url)) return { ok: false, reason: 'redirect-cross-origin' };
    const plain: Record<string, string> = {};
    headers.forEach((v, k) => { plain[k] = v; });
    let res: TransportResponse | null = null;
    // Each address in the vetted list, in order, until one connects (a dual-stack name whose first
    // answer is unreachable from this host). Every one of them passed the check above.
    for (const pinned of check.addresses) {
      const left = deadline - Date.now();
      if (left <= 0) return { ok: false, reason: 'timeout', ...unsent() };
      try {
        res = await raceDeadline(
          Promise.resolve().then(() => transport({ url: check.url, hostname: check.hostname, address: pinned.address, family: pinned.family, method, headers: plain, body, timeoutMs: left, maxBodyBytes })),
          left,
        );
        break;
      } catch (err) {
        const failure = transportFailure(err);
        if (!failure.connectFailed) return { ok: false, reason: failure.reason, ...(failure.notSent ? unsent() : {}) };
      }
    }
    if (!res) return { ok: false, reason: 'unreachable', ...unsent() };
    const location = res.headers.location;
    if (REDIRECT_STATUSES.has(res.status) && typeof location === 'string' && location.length > 0) {
      if (hops >= maxRedirects) return { ok: false, reason: 'redirect-limit' };
      let next: URL;
      try {
        next = new URL(location, check.url);
      } catch {
        return { ok: false, reason: 'destination-scheme' };
      }
      if (res.status === 303 ? method !== 'HEAD' : (res.status === 301 || res.status === 302) && method === 'POST') {
        method = 'GET';
        body = null;
        for (const h of BODY_HEADERS) headers.delete(h);
      }
      previous = check.url;
      current = next;
      hops += 1;
      continue;
    }
    return {
      ok: true,
      status: res.status,
      headers: res.headers,
      body: maxBodyBytes > 0 ? res.body.subarray(0, maxBodyBytes) : null,
      bodyTruncated: maxBodyBytes > 0 && (res.truncated || res.body.byteLength > maxBodyBytes),
      url: check.url.toString(),
    };
  }
}
