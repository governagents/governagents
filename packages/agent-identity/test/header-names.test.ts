import { describe, expect, it } from 'bun:test';
import { generateAgentKeypair, readSignatureHeaders, signedHeaders, verifySignedRequest } from '../src/index';
import { aliasRequestHeaderNames, headerNamesMiddleware, mirrorResponseHeaderNames, newHeaderName, oldHeaderName, type HeaderNamesContext } from '../src/header-names';

const renamed = (headers: Record<string, string>) => Object.fromEntries(Object.entries(headers).map(([k, v]) => [newHeaderName(k), v]));

describe('header names: x-governagents-* and x-swayantra-*', () => {
  it('maps a name to the other prefix and leaves other names alone', () => {
    expect(newHeaderName('X-SwaYantra-Outcome')).toBe('x-governagents-outcome');
    expect(oldHeaderName('x-governagents-outcome')).toBe('x-swayantra-outcome');
    expect(newHeaderName('content-type')).toBe('content-type');
    expect(oldHeaderName('authorization')).toBe('authorization');
  });

  it('makes a new-name request header readable under the old name, and an old one under the new name', () => {
    const h = new Headers({ 'x-governagents-agent': 'a1', 'x-swayantra-nonce': 'n1', 'content-type': 'application/json' });
    const r = aliasRequestHeaderNames(h);
    expect(h.get('x-swayantra-agent')).toBe('a1');
    expect(h.get('x-governagents-nonce')).toBe('n1');
    expect(r.oldNamesUsed).toEqual(['x-swayantra-nonce']);
    expect(r.conflicts).toEqual([]);
    expect(h.get('content-type')).toBe('application/json');
  });

  it('keeps the new name\'s value when both are sent and differ', () => {
    const h = new Headers({ 'x-governagents-approval': 'new', 'x-swayantra-approval': 'old' });
    const r = aliasRequestHeaderNames(h);
    expect(h.get('x-swayantra-approval')).toBe('new');
    expect(h.get('x-governagents-approval')).toBe('new');
    expect(r.conflicts).toEqual(['x-governagents-approval']);
    expect(r.oldNamesUsed).toEqual([]);
  });

  it('sends every response header under both names without overwriting one the handler set', () => {
    const h = new Headers({ 'x-swayantra-outcome': 'allowed', 'x-governagents-decision-id': 'd1', 'x-swayantra-quota': 'old', 'x-governagents-quota': 'new' });
    mirrorResponseHeaderNames(h);
    expect(h.get('x-governagents-outcome')).toBe('allowed');
    expect(h.get('x-swayantra-decision-id')).toBe('d1');
    expect(h.get('x-swayantra-quota')).toBe('old');
    expect(h.get('x-governagents-quota')).toBe('new');
  });

  it('verifies a request signed as today and sent with only the new header names', () => {
    const kp = generateAgentKeypair();
    const body = '{"ok":true}';
    const sent = new Headers(renamed(signedHeaders({ agentId: 'agent-1', method: 'POST', path: '/mcp', body, privateKeyPem: kp.privateKeyPem })));
    expect(sent.get('x-swayantra-signature')).toBeNull();
    aliasRequestHeaderNames(sent);
    const sig = readSignatureHeaders((n) => sent.get(n) ?? undefined);
    expect(sig?.agentId).toBe('agent-1');
    const v = verifySignedRequest({ method: 'POST', path: '/mcp', body, header: (n) => sent.get(n) ?? undefined, publicKey: kp.publicKey });
    expect(v.ok).toBe(true);
  });

  it('the middleware aliases the request, mirrors the response and notes an old name once', async () => {
    const lines: string[] = [];
    const mw = headerNamesMiddleware((l) => lines.push(l));
    for (let i = 0; i < 2; i += 1) {
      const c: HeaderNamesContext = { req: { raw: new Request('http://x/', { headers: { 'x-swayantra-agent': 'a1' } }) }, res: new Response('') };
      await mw(c, async () => {
        expect(c.req.raw.headers.get('x-governagents-agent')).toBe('a1');
        c.res = new Response('ok', { headers: { 'x-swayantra-outcome': 'allowed' } });
      });
      expect(c.res.headers.get('x-governagents-outcome')).toBe('allowed');
    }
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain('x-swayantra-agent');
  });

  it('copies a response whose headers cannot be changed, and never stops the request when a step fails', async () => {
    const frozen = Response.redirect('http://x/next', 302);
    const lines: string[] = [];
    const c = { req: { raw: new Request('http://x/') }, res: frozen } as HeaderNamesContext;
    const mw = headerNamesMiddleware((l) => lines.push(l));
    await mw(c, async () => {
      c.res = new Response(null, { status: 204, headers: { 'x-swayantra-replayed': '1' } });
      Object.defineProperty(c.res.headers, 'set', { value: () => { throw new TypeError('immutable'); } });
    });
    expect(c.res.headers.get('x-governagents-replayed')).toBe('1');
    expect(c.res.status).toBe(204);

    let ran = false;
    const broken = { req: { raw: { get headers(): Headers { throw new Error('no headers'); } } as unknown as Request }, res: new Response('') } as HeaderNamesContext;
    await headerNamesMiddleware((l) => lines.push(l))(broken, async () => { ran = true; });
    expect(ran).toBe(true);
    expect(lines.some((l) => l.includes('request headers left as sent'))).toBe(true);
  });
});
