/**
 * Outbound destination guard: checkDestination refuses every address
 * class by literal and by name, mixed and missing answers, http without the
 * switch, credentials and local names; the operator allowlist lifts only
 * private and CGNAT addresses; guardedFetch pins the vetted address, survives
 * rebinding, re-checks every redirect hop, serializes FormData, and never
 * passes a transport's error text on. Stub resolver and transport only; the
 * real transport is covered by destination-pin.test.ts.
 */
import { describe, expect, it } from 'bun:test';
import { absoluteName, checkDestination, createSystemResolver, DESTINATION_REFUSALS, GUARDED_FETCH_REASONS, guardedFetch, noProxyMatches, TransportError, type DestinationRefusal, type Resolver, type TransportRequest, type TransportResponse } from '../src/destination';

const PUBLIC_V4 = '93.184.215.14';
const PUBLIC_V6 = '2606:2800:21f:cb07:6820:80da:af6b:8b2c';

function resolverOf(map: Record<string, string[]>, calls: string[] = []): Resolver {
  return async (host) => {
    calls.push(host);
    const answers = map[host];
    if (!answers) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${host} (resolver at 10.0.0.53)`), { code: 'ENOTFOUND' });
    return answers.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
  };
}

type Reply = Partial<TransportResponse> | ((req: TransportRequest) => Partial<TransportResponse> | Promise<Partial<TransportResponse>>);

function stubTransport(replies: Reply[] = [{ status: 200 }]) {
  const calls: TransportRequest[] = [];
  let i = 0;
  const transport = async (req: TransportRequest): Promise<TransportResponse> => {
    calls.push(req);
    const r = replies[Math.min(i, replies.length - 1)] as Reply;
    i += 1;
    const out = typeof r === 'function' ? await r(req) : r;
    return { status: out.status ?? 200, headers: out.headers ?? {}, body: out.body ?? new Uint8Array(0), truncated: out.truncated ?? false };
  };
  return { transport, calls };
}

/** Each refused class, as a literal URL host, the address a name resolves to, and the reason. */
const REFUSED: Array<[string, DestinationRefusal]> = [
  ['10.0.0.1', 'destination-private'],
  ['172.20.1.1', 'destination-private'],
  ['192.168.0.10', 'destination-private'],
  ['100.64.0.1', 'destination-private'], // CGNAT
  ['127.0.0.1', 'destination-private'], // loopback
  ['169.254.10.10', 'destination-private'], // link-local
  ['169.254.169.254', 'destination-metadata'],
  ['169.254.170.2', 'destination-metadata'],
  ['100.100.100.200', 'destination-metadata'],
  ['168.63.129.16', 'destination-metadata'],
  ['0.0.0.0', 'destination-reserved'], // unspecified
  ['224.0.0.251', 'destination-reserved'], // multicast
  ['192.0.2.1', 'destination-reserved'], // documentation
  ['240.0.0.1', 'destination-reserved'], // reserved
  ['198.18.0.1', 'destination-reserved'],
  ['::1', 'destination-private'],
  ['fe80::1', 'destination-private'],
  ['fd12::1', 'destination-private'],
  ['fd00:ec2::254', 'destination-metadata'],
  ['fd20:ce::254', 'destination-metadata'],
  ['::', 'destination-reserved'],
  ['ff02::1', 'destination-reserved'],
  ['2001:db8::1', 'destination-reserved'],
  ['2001::1', 'destination-reserved'], // Teredo
  ['2002:a00:1::1', 'destination-reserved'], // 6to4
  ['::ffff:127.0.0.1', 'destination-private'],
  ['::ffff:169.254.169.254', 'destination-metadata'],
  ['64:ff9b::10.0.0.1', 'destination-private'],
];

const literalUrl = (ip: string) => (ip.includes(':') ? `https://[${ip}]/` : `https://${ip}/`);

describe('checkDestination: addresses', () => {
  it('refuses every refused class by literal', async () => {
    for (const [ip, reason] of REFUSED) expect({ ip, r: await checkDestination(literalUrl(ip)) }).toEqual({ ip, r: { ok: false, reason } });
  });

  it('refuses every refused class by a name that resolves to it', async () => {
    const map: Record<string, string[]> = {};
    REFUSED.forEach(([ip], i) => { map[`h${i}.example.com`] = [ip]; });
    const resolve = resolverOf(map);
    for (const [i, [ip, reason]] of REFUSED.entries()) expect({ ip, r: await checkDestination(`https://h${i}.example.com/x`, { resolve }) }).toEqual({ ip, r: { ok: false, reason } });
  });

  it('classifies decimal, octal and hex IPv4 hosts after the URL parser normalises them', async () => {
    for (const url of ['https://2130706433/', 'https://0x7f000001/', 'https://0177.0.0.1/', 'https://0x7f.1/', 'https://127.1/', 'https://%31%32%37.0.0.1/', 'https://127。0。0。1/']) expect({ url, r: await checkDestination(url) }).toEqual({ url, r: { ok: false, reason: 'destination-private' } });
    expect(await checkDestination('https://0xA9FEA9FE/latest/meta-data/')).toEqual({ ok: false, reason: 'destination-metadata' });
    expect(await checkDestination('https://0/')).toEqual({ ok: false, reason: 'destination-reserved' });
  });

  it('allows a public literal and a public name, returning the vetted addresses', async () => {
    const lit = await checkDestination(`https://${PUBLIC_V4}:8443/services/collector`);
    expect(lit).toMatchObject({ ok: true, hostname: PUBLIC_V4, addresses: [{ address: PUBLIC_V4, family: 4 }] });
    const v6 = await checkDestination(`https://[${PUBLIC_V6}]/`);
    expect(v6).toMatchObject({ ok: true, hostname: PUBLIC_V6, addresses: [{ address: PUBLIC_V6, family: 6 }] });
    const named = await checkDestination('https://SIEM.Example.com./hec', { resolve: resolverOf({ 'siem.example.com': [PUBLIC_V4, PUBLIC_V6] }) });
    expect(named).toMatchObject({ ok: true, hostname: 'siem.example.com', addresses: [{ address: PUBLIC_V4, family: 4 }, { address: PUBLIC_V6, family: 6 }] });
    if (named.ok) expect(named.url.pathname).toBe('/hec');
  });

  it('refuses a name with one internal answer among public ones, and the most severe class wins', async () => {
    const resolve = resolverOf({ 'mixed.example.com': [PUBLIC_V4, '10.0.0.7'], 'meta.example.com': ['10.0.0.7', '169.254.169.254', '192.0.2.1'], 'odd.example.com': [PUBLIC_V4, 'not-an-ip'] });
    expect(await checkDestination('https://mixed.example.com/', { resolve })).toEqual({ ok: false, reason: 'destination-private' });
    expect(await checkDestination('https://meta.example.com/', { resolve })).toEqual({ ok: false, reason: 'destination-metadata' });
    expect(await checkDestination('https://odd.example.com/', { resolve })).toEqual({ ok: false, reason: 'destination-reserved' });
  });

  it('refuses a name that does not resolve, resolves to nothing, or resolves too slowly', async () => {
    expect(await checkDestination('https://nowhere.example.com/', { resolve: resolverOf({}) })).toEqual({ ok: false, reason: 'destination-unresolvable' });
    expect(await checkDestination('https://empty.example.com/', { resolve: resolverOf({ 'empty.example.com': [] }) })).toEqual({ ok: false, reason: 'destination-unresolvable' });
    expect(await checkDestination('https://bad.example.com/', { resolve: (async () => null) as unknown as Resolver })).toEqual({ ok: false, reason: 'destination-unresolvable' });
    expect(await checkDestination('https://sync-throw.example.com/', { resolve: (() => { throw new Error('boom'); }) as unknown as Resolver })).toEqual({ ok: false, reason: 'destination-unresolvable' });
    const hang: Resolver = () => new Promise(() => {});
    expect(await checkDestination('https://slow.example.com/', { resolve: hang, timeoutMs: 30 })).toEqual({ ok: false, reason: 'destination-unresolvable' });
  });
});

describe('checkDestination: scheme, credentials and names', () => {
  it('refuses http unless allowHttp, and every other scheme always', async () => {
    const resolve = resolverOf({ 'siem.example.com': [PUBLIC_V4] });
    expect(await checkDestination('http://siem.example.com/', { resolve })).toEqual({ ok: false, reason: 'destination-scheme' });
    expect(await checkDestination('http://siem.example.com/', { resolve, allowHttp: true })).toMatchObject({ ok: true });
    expect(await checkDestination('http://127.0.0.1/', { allowHttp: true })).toEqual({ ok: false, reason: 'destination-private' });
    for (const url of ['ftp://siem.example.com/', 'file:///etc/passwd', 'gopher://siem.example.com/', 'ws://siem.example.com/', 'data:text/plain,hi', 'javascript:alert(1)', 'not a url', '/relative/path', '']) {
      expect({ url, r: await checkDestination(url, { resolve, allowHttp: true }) }).toEqual({ url, r: { ok: false, reason: 'destination-scheme' } });
    }
  });

  it('refuses credentials in the URL', async () => {
    const resolve = resolverOf({ 'siem.example.com': [PUBLIC_V4] });
    for (const url of ['https://user:pw@siem.example.com/', 'https://user@siem.example.com/', 'https://:pw@siem.example.com/']) expect(await checkDestination(url, { resolve })).toEqual({ ok: false, reason: 'destination-credentials' });
  });

  it('refuses local and metadata names before any lookup, trailing dots included', async () => {
    const calls: string[] = [];
    const resolve = resolverOf({}, calls);
    for (const url of ['https://localhost/', 'https://localhost./', 'https://LOCALHOST../', 'https://app.localhost/', 'https://printer.local/', 'https://svc.internal/', 'https://svc.internal./', 'https://metadata.google.internal/computeMetadata/v1/', 'https://metadata.goog/', 'https://ⓛocalhost/']) {
      expect({ url, r: await checkDestination(url, { resolve }) }).toEqual({ url, r: { ok: false, reason: 'destination-name' } });
    }
    expect(calls).toEqual([]);
  });

  it('refuses a single-label name before any lookup: search domains would make it an internal service', async () => {
    const calls: string[] = [];
    const resolve = resolverOf({ postgres: ['93.184.215.14'], app: ['93.184.215.14'] }, calls);
    for (const url of ['https://postgres/', 'https://postgres./', 'https://app:3000/mcp', 'https://gateway/', 'https://metadata/computeMetadata/v1/', 'https://instance-data/latest/', 'https://kubernetes/', 'https://email-daemon/', 'https://xn--nxasmq6b/']) {
      expect({ url, r: await checkDestination(url, { resolve }) }).toEqual({ url, r: { ok: false, reason: 'destination-name' } });
    }
    expect(calls).toEqual([]);
  });

  it('the default resolver looks up the absolute name, so the host\'s search domains never apply', async () => {
    const looked: string[] = [];
    const lookup = async (hostname: string) => {
      looked.push(hostname);
      if (hostname === 'mcp.example.' || hostname === 'kubernetes.default.svc.cluster.local.') return [{ address: PUBLIC_V4, family: 4 }];
      // a search-domain expansion would find these; the absolute name does not
      if (hostname === 'kubernetes.default.svc') return [{ address: '10.96.0.1', family: 4 }];
      throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), { code: 'ENOTFOUND' });
    };
    expect(await checkDestination('https://mcp.example/', { lookup })).toMatchObject({ ok: true, hostname: 'mcp.example', addresses: [{ address: PUBLIC_V4 }] });
    expect(await checkDestination('https://MCP.Example../', { lookup })).toMatchObject({ ok: true, hostname: 'mcp.example' });
    // `kubernetes.default.svc` only resolves through a search domain: the same answer as a name that does not exist
    expect(await checkDestination('https://kubernetes.default.svc/', { lookup })).toEqual({ ok: false, reason: 'destination-unresolvable' });
    expect(await checkDestination('https://does-not-exist-7f3a.example.com/', { lookup })).toEqual({ ok: false, reason: 'destination-unresolvable' });
    expect(await checkDestination('https://postgres/', { lookup })).toEqual({ ok: false, reason: 'destination-name' });
    expect(looked).toEqual(['mcp.example.', 'mcp.example.', 'kubernetes.default.svc.', 'does-not-exist-7f3a.example.com.']);
    expect(absoluteName('a.example')).toBe('a.example.');
    expect(absoluteName('a.example..')).toBe('a.example.');
    // the exported default is the absolute lookup too
    const seen: string[] = [];
    await createSystemResolver(async (h) => { seen.push(h); return []; })('mcp.example');
    expect(seen).toEqual(['mcp.example.']);
  });

  it('an operator-listed suffix lifts a single-label name too, and is looked up as written', async () => {
    const looked: string[] = [];
    const lookup = async (hostname: string) => {
      looked.push(hostname);
      return [{ address: '10.20.30.40', family: 4 }];
    };
    const allowPrivate = { cidrs: ['10.20.0.0/16'], hostSuffixes: ['splunk', 'corp.example'] };
    expect(await checkDestination('https://splunk:8088/', { lookup, allowPrivate })).toMatchObject({ ok: true, hostname: 'splunk' });
    expect(await checkDestination('https://jira.corp.example/', { lookup, allowPrivate })).toMatchObject({ ok: true });
    expect(await checkDestination('https://postgres/', { lookup, allowPrivate })).toEqual({ ok: false, reason: 'destination-name' });
    expect(looked).toEqual(['splunk', 'jira.corp.example']);
  });
});

describe('checkDestination: the operator allowlist (allowPrivate)', () => {
  const resolve = resolverOf({
    'splunk.corp.internal': ['10.20.30.40'],
    'jira.corp.example': ['10.20.30.41'],
    'cgnat.corp.example': ['100.70.0.9'],
    'unlisted.corp.internal': ['10.99.0.1'],
    'imds.corp.internal': ['169.254.169.254'],
    'loop.corp.internal': ['127.0.0.1'],
    'll.corp.internal': ['fe80::1'],
    'v6.corp.internal': ['fd00:ec2::254'],
  });
  const allowPrivate = { cidrs: ['10.20.0.0/16', '100.64.0.0/10', '169.254.0.0/16', '127.0.0.0/8', 'fe80::/10', 'fd00::/8', 'not-a-cidr'], hostSuffixes: ['.corp.internal', 'google.internal', 'goog', ''] };

  it('a listed CIDR lets a 10.x answer through, by name and by literal', async () => {
    expect(await checkDestination('https://jira.corp.example/', { resolve, allowPrivate })).toMatchObject({ ok: true, addresses: [{ address: '10.20.30.41', family: 4 }] });
    expect(await checkDestination('https://10.20.30.40:8088/services/collector', { allowPrivate })).toMatchObject({ ok: true });
    expect(await checkDestination('https://cgnat.corp.example/', { resolve, allowPrivate })).toMatchObject({ ok: true });
  });

  it('a listed suffix lets splunk.corp.internal resolve to a listed address', async () => {
    expect(await checkDestination('https://splunk.corp.internal:8088/', { resolve, allowPrivate })).toMatchObject({ ok: true, hostname: 'splunk.corp.internal', addresses: [{ address: '10.20.30.40' }] });
  });

  it('a listed suffix lifts only the name: the address must still be listed', async () => {
    expect(await checkDestination('https://unlisted.corp.internal/', { resolve, allowPrivate })).toEqual({ ok: false, reason: 'destination-private' });
    expect(await checkDestination('https://jira.corp.example/', { resolve, allowPrivate: { cidrs: [], hostSuffixes: ['corp.example'] } })).toEqual({ ok: false, reason: 'destination-private' });
  });

  it('metadata, loopback and link-local stay refused even when listed', async () => {
    for (const url of ['https://169.254.169.254/', 'https://127.0.0.1/', 'https://[fe80::1]/', 'https://[fd00:ec2::254]/', 'https://100.100.100.200/']) expect({ url, ok: (await checkDestination(url, { allowPrivate })).ok }).toEqual({ url, ok: false });
    expect(await checkDestination('https://169.254.169.254/', { allowPrivate })).toEqual({ ok: false, reason: 'destination-metadata' });
    expect(await checkDestination('https://127.0.0.1/', { allowPrivate })).toEqual({ ok: false, reason: 'destination-private' });
    expect(await checkDestination('https://imds.corp.internal/', { resolve, allowPrivate })).toEqual({ ok: false, reason: 'destination-metadata' });
    expect(await checkDestination('https://loop.corp.internal/', { resolve, allowPrivate })).toEqual({ ok: false, reason: 'destination-private' });
    expect(await checkDestination('https://ll.corp.internal/', { resolve, allowPrivate })).toEqual({ ok: false, reason: 'destination-private' });
    expect(await checkDestination('https://v6.corp.internal/', { resolve, allowPrivate })).toEqual({ ok: false, reason: 'destination-metadata' });
    expect(await checkDestination('https://metadata.google.internal/', { resolve, allowPrivate })).toEqual({ ok: false, reason: 'destination-name' });
    expect(await checkDestination('https://metadata.goog/', { resolve, allowPrivate })).toEqual({ ok: false, reason: 'destination-name' });
    expect(await checkDestination('https://localhost/', { resolve, allowPrivate })).toEqual({ ok: false, reason: 'destination-name' });
  });

  it('without the option, all of them are refused', async () => {
    for (const url of ['https://jira.corp.example/', 'https://10.20.30.40/', 'https://cgnat.corp.example/', 'https://splunk.corp.internal/', 'https://169.254.169.254/', 'https://127.0.0.1/', 'https://[fe80::1]/', 'https://metadata.google.internal/']) {
      expect({ url, ok: (await checkDestination(url, { resolve })).ok }).toEqual({ url, ok: false });
      expect({ url, ok: (await checkDestination(url, { resolve, allowPrivate: null })).ok }).toEqual({ url, ok: false });
    }
  });
});

describe('guardedFetch', () => {
  const resolve = resolverOf({ 'siem.example.com': [PUBLIC_V4, PUBLIC_V6], 'other.example.com': [PUBLIC_V4], 'inside.example.com': ['10.0.0.5'] });

  it('connects to the vetted address and speaks to the original name', async () => {
    const { transport, calls } = stubTransport([{ status: 202, headers: { 'content-type': 'application/json' } }]);
    const r = await guardedFetch('https://siem.example.com/services/collector?x=1', { method: 'post', headers: { authorization: 'Splunk t0k3n', host: 'evil.example', 'content-length': '999', connection: 'keep-alive' }, body: '{"a":1}' }, { resolve, transport });
    expect(r).toEqual({ ok: true, status: 202, headers: { 'content-type': 'application/json' }, body: null, bodyTruncated: false, url: 'https://siem.example.com/services/collector?x=1' });
    expect(calls).toHaveLength(1);
    const c = calls[0]!;
    expect({ address: c.address, family: c.family, hostname: c.hostname, method: c.method, path: c.url.pathname + c.url.search }).toEqual({ address: PUBLIC_V4, family: 4, hostname: 'siem.example.com', method: 'POST', path: '/services/collector?x=1' });
    expect(c.headers.authorization).toBe('Splunk t0k3n');
    expect(c.headers.host).toBeUndefined();
    expect(c.headers['content-length']).toBeUndefined();
    expect(c.headers.connection).toBeUndefined();
    expect(c.headers['content-type']).toBe('text/plain;charset=UTF-8');
    expect(new TextDecoder().decode(c.body!)).toBe('{"a":1}');
    expect(c.maxBodyBytes).toBe(0);
  });

  it('returns a capped body only to callers that ask for one', async () => {
    const big = new TextEncoder().encode('{"key":"SEC-1","pad":"' + 'x'.repeat(100) + '"}');
    const { transport, calls } = stubTransport([{ status: 201, body: big }]);
    const r = await guardedFetch('https://siem.example.com/rest/api/3/issue', { method: 'POST' }, { resolve, transport, maxBodyBytes: 16 });
    expect(r).toMatchObject({ ok: true, status: 201, bodyTruncated: true });
    if (r.ok) expect(new TextDecoder().decode(r.body!)).toBe('{"key":"SEC-1","');
    expect(calls[0]!.maxBodyBytes).toBe(16);
    const small = stubTransport([{ status: 200, body: new TextEncoder().encode('{"ok":1}') }]);
    const s = await guardedFetch('https://siem.example.com/', {}, { resolve, transport: small.transport, maxBodyBytes: 1024 });
    expect(s).toMatchObject({ ok: true, bodyTruncated: false });
    if (s.ok) expect(new TextDecoder().decode(s.body!)).toBe('{"ok":1}');
  });

  it('a non-2xx answer is a status, with no body unless asked', async () => {
    const { transport } = stubTransport([{ status: 500, body: new TextEncoder().encode('MARKER-upstream-stack-trace at 10.1.2.3') }]);
    const r = await guardedFetch('https://siem.example.com/', { method: 'POST', body: 'x' }, { resolve, transport });
    expect(r).toEqual({ ok: true, status: 500, headers: {}, body: null, bodyTruncated: false, url: 'https://siem.example.com/' });
    expect(JSON.stringify(r)).not.toContain('MARKER');
  });

  it('refuses before connecting: the transport never sees an internal destination', async () => {
    const { transport, calls } = stubTransport();
    expect(await guardedFetch('https://inside.example.com/', {}, { resolve, transport })).toEqual({ ok: false, reason: 'destination-private', sent: false });
    expect(await guardedFetch('https://169.254.169.254/latest/meta-data/', {}, { transport })).toEqual({ ok: false, reason: 'destination-metadata', sent: false });
    expect(await guardedFetch('http://siem.example.com/', {}, { resolve, transport })).toEqual({ ok: false, reason: 'destination-scheme', sent: false });
    expect(await guardedFetch('not a url', {}, { transport })).toEqual({ ok: false, reason: 'destination-scheme', sent: false });
    expect(calls).toEqual([]);
    const http = await guardedFetch('http://siem.example.com/', {}, { resolve, transport, allowHttp: true });
    expect(http).toMatchObject({ ok: true });
    expect(calls).toHaveLength(1);
  });

  it('rebinding: a resolver that answers public first and 127.0.0.1 next never yields a connection to 127.0.0.1', async () => {
    let n = 0;
    const rebinding: Resolver = async () => (n++ === 0 ? [{ address: PUBLIC_V4, family: 4 }] : [{ address: '127.0.0.1', family: 4 }]);
    const one = stubTransport([{ status: 200 }]);
    expect(await guardedFetch('https://rebind.example.com/', {}, { resolve: rebinding, transport: one.transport })).toMatchObject({ ok: true, status: 200 });
    expect(n).toBe(1);
    expect(one.calls.map((c) => c.address)).toEqual([PUBLIC_V4]);
    // A same-origin redirect resolves again, and the second answer is refused.
    n = 0;
    const two = stubTransport([{ status: 302, headers: { location: '/again' } }, { status: 200 }]);
    expect(await guardedFetch('https://rebind.example.com/', {}, { resolve: rebinding, transport: two.transport })).toEqual({ ok: false, reason: 'destination-private' });
    expect(two.calls.map((c) => c.address)).toEqual([PUBLIC_V4]);
  });

  it('dual stack: when the first vetted address cannot be connected, it tries the next one, pinned, and no other', async () => {
    const v6first = resolverOf({ 'dual.example.com': [PUBLIC_V6, PUBLIC_V4] });
    const calls: TransportRequest[] = [];
    const noV6: (req: TransportRequest) => Promise<TransportResponse> = async (req) => {
      calls.push(req);
      if (req.family === 6) throw Object.assign(new Error(`connect ENETUNREACH ${req.address}:443 MARKER`), { code: 'ENETUNREACH', syscall: 'connect' });
      return { status: 202, headers: {}, body: new Uint8Array(0), truncated: false };
    };
    const r = await guardedFetch('https://dual.example.com/collector', { method: 'POST', body: 'e' }, { resolve: v6first, transport: noV6 });
    expect(r).toMatchObject({ ok: true, status: 202 });
    expect(calls.map((c) => [c.address, c.family, c.hostname])).toEqual([[PUBLIC_V6, 6, 'dual.example.com'], [PUBLIC_V4, 4, 'dual.example.com']]);
    // a proxy that refuses the tunnel to the first address counts the same way (nothing was sent)
    const tunnel = stubTransport();
    let first = true;
    const refusedTunnel = async (req: TransportRequest) => {
      if (first) { first = false; tunnel.calls.push(req); throw new TransportError('unreachable', { connectFailed: true }); }
      return tunnel.transport(req);
    };
    expect(await guardedFetch('https://dual.example.com/', {}, { resolve: v6first, transport: refusedTunnel })).toMatchObject({ ok: true, status: 200 });
    expect(tunnel.calls.map((c) => c.address)).toEqual([PUBLIC_V6, PUBLIC_V4]);
    // every address unreachable: one attempt each, then unreachable, with no error text
    const all = stubTransport();
    const refuseAll = async (req: TransportRequest) => { all.calls.push(req); throw Object.assign(new Error('connect ECONNREFUSED 10.0.0.9 MARKER'), { code: 'ECONNREFUSED' }); };
    const none = await guardedFetch('https://dual.example.com/', {}, { resolve: v6first, transport: refuseAll });
    expect(none).toEqual({ ok: false, reason: 'unreachable', sent: false });
    expect(JSON.stringify(none)).not.toContain('MARKER');
    expect(all.calls.map((c) => c.address)).toEqual([PUBLIC_V6, PUBLIC_V4]);
  });

  it('never retries once the request may have been sent: a reset, a timeout or a TLS error ends the send', async () => {
    const v6first = resolverOf({ 'dual.example.com': [PUBLIC_V6, PUBLIC_V4] });
    for (const thrown of [Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }), new Error('no code'), new TransportError('unreachable'), new TransportError('tls-error'), Object.assign(new Error('x'), { code: 'ETIMEDOUT' })]) {
      const calls: string[] = [];
      const r = await guardedFetch('https://dual.example.com/', { method: 'POST', body: 'ticket' }, { resolve: v6first, transport: async (req) => { calls.push(req.address); throw thrown; } });
      expect(r.ok).toBe(false);
      expect(calls).toEqual([PUBLIC_V6]);
    }
    // the next address is never fetched by a new lookup: one resolution per hop
    const lookups: string[] = [];
    const counting = resolverOf({ 'dual.example.com': [PUBLIC_V6, PUBLIC_V4] }, lookups);
    await guardedFetch('https://dual.example.com/', {}, { resolve: counting, transport: async (req) => { if (req.family === 6) throw Object.assign(new Error('x'), { code: 'EHOSTUNREACH' }); return { status: 200, headers: {}, body: new Uint8Array(0), truncated: false }; } });
    expect(lookups).toEqual(['dual.example.com']);
  });

  it('follows a same-origin redirect, re-checking the hop', async () => {
    const { transport, calls } = stubTransport([{ status: 301, headers: { location: 'https://SIEM.example.com:443/v2/collector' } }, { status: 200 }]);
    const r = await guardedFetch('https://siem.example.com/collector', { method: 'GET', headers: { authorization: 'Bearer t' } }, { resolve, transport });
    expect(r).toMatchObject({ ok: true, status: 200, url: 'https://siem.example.com/v2/collector' });
    expect(calls.map((c) => c.url.pathname)).toEqual(['/collector', '/v2/collector']);
    expect(calls[1]!.headers.authorization).toBe('Bearer t');
  });

  it('refuses a redirect to the metadata address, to a name that resolves inside, and to another origin', async () => {
    for (const [location, reason] of [
      ['https://169.254.169.254/latest/meta-data/iam/security-credentials/', 'destination-metadata'],
      ['https://[::ffff:169.254.169.254]/', 'destination-metadata'],
      ['https://inside.example.com/', 'destination-private'],
      ['https://localhost/', 'destination-name'],
      ['http://siem.example.com/', 'destination-scheme'],
      ['https://u:p@siem.example.com/', 'destination-credentials'],
      ['https://other.example.com/', 'redirect-cross-origin'],
      ['https://siem.example.com:8443/', 'redirect-cross-origin'],
      ['https://[', 'destination-scheme'],
    ] as const) {
      const { transport, calls } = stubTransport([{ status: 302, headers: { location } }, { status: 200 }]);
      expect({ location, r: await guardedFetch('https://siem.example.com/', { headers: { authorization: 'Bearer secret' } }, { resolve, transport }) }).toEqual({ location, r: { ok: false, reason } });
      expect(calls).toHaveLength(1);
    }
    // http to https on the same host is still another origin (dev switch on)
    const up = stubTransport([{ status: 308, headers: { location: 'https://siem.example.com/' } }]);
    expect(await guardedFetch('http://siem.example.com/', {}, { resolve, transport: up.transport, allowHttp: true })).toEqual({ ok: false, reason: 'redirect-cross-origin' });
  });

  it('follows at most three hops; the fourth is refused', async () => {
    const hop = (n: number) => ({ status: 307, headers: { location: `/hop${n}` } });
    const three = stubTransport([hop(1), hop(2), hop(3), { status: 200 }]);
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve, transport: three.transport })).toMatchObject({ ok: true, status: 200, url: 'https://siem.example.com/hop3' });
    const four = stubTransport([hop(1), hop(2), hop(3), hop(4), { status: 200 }]);
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve, transport: four.transport })).toEqual({ ok: false, reason: 'redirect-limit' });
    expect(four.calls).toHaveLength(4);
    const none = stubTransport([hop(1)]);
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve, transport: none.transport, maxRedirects: 0 })).toEqual({ ok: false, reason: 'redirect-limit' });
  });

  it('303 and a POST under 301/302 continue as a bodiless GET; 307 and 308 keep the method and body', async () => {
    for (const status of [301, 302, 303]) {
      const { transport, calls } = stubTransport([{ status, headers: { location: '/next' } }, { status: 200 }]);
      await guardedFetch('https://siem.example.com/', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":1}' }, { resolve, transport });
      expect({ status, method: calls[1]!.method, body: calls[1]!.body, type: calls[1]!.headers['content-type'] }).toEqual({ status, method: 'GET', body: null, type: undefined });
    }
    for (const status of [307, 308]) {
      const { transport, calls } = stubTransport([{ status, headers: { location: '/next' } }, { status: 200 }]);
      await guardedFetch('https://siem.example.com/', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"a":1}' }, { resolve, transport });
      expect({ status, method: calls[1]!.method, body: new TextDecoder().decode(calls[1]!.body!), type: calls[1]!.headers['content-type'] }).toEqual({ status, method: 'POST', body: '{"a":1}', type: 'application/json' });
    }
    // 302 after a PUT keeps PUT (fetch semantics); a 3xx without Location is just an answer
    const put = stubTransport([{ status: 302, headers: { location: '/n' } }, { status: 204 }]);
    await guardedFetch('https://siem.example.com/', { method: 'PUT', body: 'b' }, { resolve, transport: put.transport });
    expect(put.calls[1]!.method).toBe('PUT');
    const bare = stubTransport([{ status: 304 }]);
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve, transport: bare.transport })).toMatchObject({ ok: true, status: 304 });
    const noLoc = stubTransport([{ status: 302, headers: {} }]);
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve, transport: noLoc.transport })).toMatchObject({ ok: true, status: 302 });
  });

  it('serializes a FormData body as multipart bytes, with the boundary in content-type', async () => {
    const { transport, calls } = stubTransport([{ status: 201 }]);
    const form = new FormData();
    form.append('control', 'SY-HO-02');
    form.append('file', new Blob([new TextEncoder().encode('%PDF-1.7 packet')], { type: 'application/pdf' }), 'packet.pdf');
    await guardedFetch('https://siem.example.com/api/evidence', { method: 'POST', headers: { 'content-type': 'multipart/form-data', accept: 'application/json' }, body: form }, { resolve, transport });
    const c = calls[0]!;
    const type = c.headers['content-type']!;
    const boundary = type.match(/^multipart\/form-data;\s*boundary=(.+)$/)?.[1];
    expect(boundary).toBeTruthy();
    const text = new TextDecoder().decode(c.body!);
    expect(text).toContain(`--${boundary}`);
    expect(text).toContain('name="control"');
    expect(text).toContain('SY-HO-02');
    expect(text).toContain('filename="packet.pdf"');
    expect(text).toContain('Content-Type: application/pdf');
    expect(text).toContain('%PDF-1.7 packet');
    expect(c.headers.accept).toBe('application/json');
  });

  it('sends bytes, URLSearchParams and Blob bodies as bytes', async () => {
    const bytes = stubTransport();
    await guardedFetch('https://siem.example.com/', { method: 'POST', body: new Uint8Array([1, 2, 3]) }, { resolve, transport: bytes.transport });
    expect(Array.from(bytes.calls[0]!.body!)).toEqual([1, 2, 3]);
    expect(bytes.calls[0]!.headers['content-type']).toBeUndefined();
    const buf = stubTransport();
    await guardedFetch('https://siem.example.com/', { method: 'POST', body: new Uint8Array([4, 5]).buffer }, { resolve, transport: buf.transport });
    expect(Array.from(buf.calls[0]!.body!)).toEqual([4, 5]);
    const view = stubTransport();
    await guardedFetch('https://siem.example.com/', { method: 'POST', body: new DataView(new Uint8Array([9, 8, 7]).buffer, 1, 2) }, { resolve, transport: view.transport });
    expect(Array.from(view.calls[0]!.body!)).toEqual([8, 7]);
    const params = stubTransport();
    await guardedFetch('https://siem.example.com/', { method: 'POST', body: new URLSearchParams({ a: '1', b: 'x y' }) }, { resolve, transport: params.transport });
    expect(new TextDecoder().decode(params.calls[0]!.body!)).toBe('a=1&b=x+y');
    expect(params.calls[0]!.headers['content-type']).toContain('application/x-www-form-urlencoded');
    const blob = stubTransport();
    await guardedFetch('https://siem.example.com/', { method: 'POST', headers: { 'content-type': 'application/x-ndjson' }, body: new Blob(['{"e":1}\n']) }, { resolve, transport: blob.transport });
    expect(new TextDecoder().decode(blob.calls[0]!.body!)).toBe('{"e":1}\n');
    expect(blob.calls[0]!.headers['content-type']).toBe('application/x-ndjson');
  });

  it('a transport error with an internal host in its message returns unreachable, and the message appears nowhere', async () => {
    const secret = 'connect ECONNREFUSED 10.9.8.7:8088 (splunk-hec.corp.internal) MARKER';
    for (const thrown of [new Error(secret), Object.assign(new Error(secret), { code: 'ECONNREFUSED' }), secret, { message: secret }]) {
      const r = await guardedFetch('https://siem.example.com/', {}, { resolve, transport: async () => { throw thrown; } });
      expect(r).toMatchObject({ ok: false, reason: 'unreachable' });
      expect(JSON.stringify(r)).not.toContain('MARKER');
      expect(JSON.stringify(r)).not.toContain('10.9.8.7');
    }
    const sync = await guardedFetch('https://siem.example.com/', {}, { resolve, transport: (() => { throw new Error(secret); }) as never });
    expect(sync).toEqual({ ok: false, reason: 'unreachable' });
  });

  it('maps TLS and timeout failures to their fixed reasons', async () => {
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve, transport: async () => { throw new TransportError('tls-error'); } })).toEqual({ ok: false, reason: 'tls-error' });
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve, transport: async () => { throw Object.assign(new Error('Hostname/IP does not match certificate altnames: inside.corp'), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' }); } })).toEqual({ ok: false, reason: 'tls-error', sent: false });
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve, transport: async () => { throw Object.assign(new Error('self signed'), { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' }); } })).toEqual({ ok: false, reason: 'tls-error', sent: false });
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve, transport: async () => { throw Object.assign(new Error('x'), { code: 'ETIMEDOUT' }); } })).toEqual({ ok: false, reason: 'timeout' });
    // a transport that never answers is cut off by the deadline
    const started = Date.now();
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve, transport: () => new Promise(() => {}), timeoutMs: 60 })).toEqual({ ok: false, reason: 'timeout' });
    expect(Date.now() - started).toBeLessThan(2_000);
    // the deadline covers name resolution too
    const slow: Resolver = () => new Promise((r) => setTimeout(() => r([{ address: PUBLIC_V4, family: 4 }]), 200));
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve: slow, transport: stubTransport().transport, timeoutMs: 40 })).toMatchObject({ ok: false });
    expect(await guardedFetch('https://siem.example.com/', {}, { resolve, transport: stubTransport().transport, timeoutMs: 0 })).toEqual({ ok: false, reason: 'timeout', sent: false });
  });

  it('says a request was not sent only when that is certain', async () => {
    const failing = (code: string) => guardedFetch('https://siem.example.com/', { method: 'POST', body: '{}' }, { resolve, transport: async () => { throw Object.assign(new Error('x'), { code }); } });
    for (const code of ['ECONNREFUSED', 'EHOSTUNREACH', 'CERT_HAS_EXPIRED']) expect(await failing(code)).toMatchObject({ ok: false, sent: false });
    // A reset, a time limit or a broken TLS record can come after the request was written.
    for (const code of ['ECONNRESET', 'ETIMEDOUT', 'EPROTO', 'ERR_SSL_BAD_RECORD_MAC', 'EPIPE']) expect(await failing(code)).not.toHaveProperty('sent');
    // A redirect is an answer: the request that got it was sent, even when the next hop is refused.
    const moved = stubTransport([{ status: 302, headers: { location: 'https://inside.example.com/' } }]);
    expect(await guardedFetch('https://siem.example.com/', { method: 'POST', body: '{}' }, { resolve, transport: moved.transport })).toEqual({ ok: false, reason: 'destination-private' });
  });

  it('a body that cannot be serialized is unreachable, not a thrown error', async () => {
    const stream = new ReadableStream({ pull() { throw new Error('MARKER stream failed'); } });
    const r = await guardedFetch('https://siem.example.com/', { method: 'POST', body: stream }, { resolve, transport: stubTransport().transport });
    expect(r).toEqual({ ok: false, reason: 'unreachable', sent: false });
  });

  it('every reason it can return is one of the fixed strings', () => {
    expect(new Set(GUARDED_FETCH_REASONS).size).toBe(GUARDED_FETCH_REASONS.length);
    for (const r of DESTINATION_REFUSALS) expect(GUARDED_FETCH_REASONS).toContain(r);
    expect(GUARDED_FETCH_REASONS).toEqual(expect.arrayContaining(['timeout', 'unreachable', 'tls-error', 'redirect-cross-origin', 'redirect-limit']));
  });
});

describe('noProxyMatches', () => {
  it('matches names, dotted suffixes, wildcards and ports', () => {
    expect(noProxyMatches(undefined, 'siem.example.com', 443)).toBe(false);
    expect(noProxyMatches('', 'siem.example.com', 443)).toBe(false);
    expect(noProxyMatches('*', 'siem.example.com', 443)).toBe(true);
    expect(noProxyMatches('example.com', 'siem.example.com', 443)).toBe(true);
    expect(noProxyMatches('.example.com', 'siem.example.com', 443)).toBe(true);
    expect(noProxyMatches('*.example.com', 'example.com', 443)).toBe(true);
    expect(noProxyMatches('ample.com', 'siem.example.com', 443)).toBe(false);
    expect(noProxyMatches('other.com, siem.example.com:8088', 'siem.example.com', 8088)).toBe(true);
    expect(noProxyMatches('siem.example.com:8088', 'siem.example.com', 443)).toBe(false);
    expect(noProxyMatches('siem.example.com:abc', 'siem.example.com', 443)).toBe(false);
    expect(noProxyMatches('[2606:4700::1]:443', '2606:4700::1', 443)).toBe(true);
    expect(noProxyMatches('[2606:4700::1', '2606:4700::1', 443)).toBe(false);
    expect(noProxyMatches('2606:4700::1', '2606:4700::1', 443)).toBe(true);
    expect(noProxyMatches('10.0.0.5 , , .', '10.0.0.5', 443)).toBe(true);
  });
});
