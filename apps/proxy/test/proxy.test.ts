/**
 * The open-source proxy end to end: signed agents and the bearer token; tools
 * listed from a stub upstream and hidden when policy denies them; tools/call
 * allowed, denied and dry-run checked; egress allowed and denied; secrets
 * masked before forwarding; an evidence bundle that the verifier accepts.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { generateAgentKeypair, signedHeaders } from '@governagents/agent-identity';
import { verifyEvidenceBundle, type EvidenceBundle } from '@governagents/anchoring';
import { loadProxyConfig } from '../src/config';
import { createProxy } from '../src/server';

describe('swayantra-proxy', () => {
  const kp = generateAgentKeypair();
  const agentId = crypto.randomUUID();
  let upstream: ReturnType<typeof Bun.serve>;
  let dir = '';
  let proxy: ReturnType<typeof createProxy>;
  const upstreamCalls: Array<Record<string, unknown>> = [];
  const mirroredRepos: Array<string | null> = [];

  beforeAll(() => {
    upstream = Bun.serve({
      port: 0,
      fetch: async (req) => {
        const body = (await req.json()) as { id: unknown; method: string; params?: { name?: string; arguments?: Record<string, unknown> } };
        if (body.method === 'tools/list') return Response.json({ jsonrpc: '2.0', id: body.id, result: { tools: [{ name: 'get_issue', description: 'read', inputSchema: { type: 'object', properties: { repo: { type: 'string', 'x-mcp-header': 'Repo' } } } }, { name: 'delete_repo', description: 'destroy', inputSchema: {} }] } });
        mirroredRepos.push(req.headers.get('mcp-param-repo'));
        upstreamCalls.push(body.params?.arguments ?? {});
        return Response.json({ jsonrpc: '2.0', id: body.id, result: { content: [{ type: 'text', text: `ok:${body.params?.name} token=sk_live_abcdefghijklmnop` }] } });
      },
    });
    dir = mkdtempSync(path.join(tmpdir(), 'sy-proxy-'));
    writeFileSync(path.join(dir, 'mine.cedar'), 'forbid(principal, action == SwaYantra::Action::"tool.call", resource) when { resource.name like "delete_*" };');
    writeFileSync(path.join(dir, 'tools.cedar'), 'permit(principal, action == SwaYantra::Action::"tool.call", resource);');
    writeFileSync(path.join(dir, 'proxy.json'), JSON.stringify({
      token: 'quickstart-token',
      agents: [{ id: agentId, slug: 'bot', publicKey: kp.publicKey }],
      policies: [{ slug: 'baseline', file: './tools.cedar', mode: 'enforce' }, { slug: 'no-deletes', file: './mine.cedar', mode: 'enforce' }, { slug: 'egress', pack: 'egress-allowlist', mode: 'enforce' }, { slug: 'no-secrets', pack: 'no-secrets-in-arguments', mode: 'warn' }],
      upstreams: [{ name: 'github', url: `http://127.0.0.1:${upstream.port}/mcp` }],
      evidence: { file: './evidence.jsonl', keyId: 'test' },
    }));
    proxy = createProxy(loadProxyConfig(path.join(dir, 'proxy.json'), {}), {
      outbound: {
        resolve: async () => [{ address: '93.184.215.14', family: 4 }],
        transport: async (request) => ({
          status: 200, headers: { 'content-type': 'application/json' },
          body: Buffer.from(JSON.stringify({ ok: true, path: request.url.pathname })), truncated: false,
        }),
      },
    });
  });
  afterAll(() => upstream.stop(true));

  const signed = (pathname: string, body: string) => proxy.app.request(pathname, { method: 'POST', headers: { 'content-type': 'application/json', ...signedHeaders({ agentId, method: 'POST', path: pathname, body, privateKeyPem: kp.privateKeyPem }) }, body });
  const rpc = async (method: string, params: unknown, id = 1) => (await signed('/mcp', JSON.stringify({ jsonrpc: '2.0', id, method, params }))).json() as Promise<{ result?: never; error?: { message: string; data?: never } }>;

  it('authenticates signed agents and the bearer token; refuses replays and strangers', async () => {
    const health = (await (await proxy.app.request('/healthz')).json()) as { ok: boolean; policies: Array<{ slug: string }> };
    expect(health.ok).toBe(true);
    expect(health.policies.map((p) => p.slug)).toEqual(['baseline', 'no-deletes', 'egress', 'no-secrets']);
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' });
    const headers = signedHeaders({ agentId, method: 'POST', path: '/mcp', body, privateKeyPem: kp.privateKeyPem });
    expect((await proxy.app.request('/mcp', { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body })).status).toBe(200);
    expect((await proxy.app.request('/mcp', { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body })).status).toBe(401);
    expect((await proxy.app.request('/mcp', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer quickstart-token' }, body })).status).toBe(200);
    expect((await proxy.app.request('/mcp', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer nope' }, body })).status).toBe(401);
    const stranger = generateAgentKeypair();
    expect((await proxy.app.request('/mcp', { method: 'POST', headers: { 'content-type': 'application/json', ...signedHeaders({ agentId: crypto.randomUUID(), method: 'POST', path: '/mcp', body, privateKeyPem: stranger.privateKeyPem }) }, body })).status).toBe(401);
  });

  it('RC1: verifies a signed request whose path carries a percent-escape against the path as the client signed it', async () => {
    // `/%6Dcp` routes to /mcp (the router decodes the escape); the client signed the escaped path, as signedFetch does.
    const ping = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' });
    expect((await signed('/%6Dcp', ping)).status).toBe(200);
  });

  it('accepts a signed request under the x-governagents-* names, and the nonce is shared across both names', async () => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' });
    const old = signedHeaders({ agentId, method: 'POST', path: '/mcp', body, privateKeyPem: kp.privateKeyPem });
    const renamed = Object.fromEntries(Object.entries(old).map(([k, v]) => [k.replace(/^x-swayantra-/, 'x-governagents-'), v]));
    expect(Object.keys(renamed).every((k) => !k.startsWith('x-swayantra-'))).toBe(true);
    expect((await proxy.app.request('/mcp', { method: 'POST', headers: { 'content-type': 'application/json', ...renamed }, body })).status).toBe(200);
    // The same signed request again, under the earlier names: a replay, refused as before.
    expect((await proxy.app.request('/mcp', { method: 'POST', headers: { 'content-type': 'application/json', ...old }, body })).status).toBe(401);
  });

  it('discovers and mirrors annotated schemas even when the first operation is tools/call', async () => {
    const result = await rpc('tools/call', { name: 'github__get_issue', arguments: { repo: 'acme/direct' } });
    expect(result.error).toBeUndefined();
    expect(mirroredRepos.at(-1)).toBe('acme/direct');
    expect(upstreamCalls.at(-1)).toEqual({ repo: 'acme/direct' });
  });

  it('lists upstream tools minus the ones policy denies; calls, denies and dry-runs; masks secrets in results', async () => {
    const list = await rpc('tools/list', {});
    expect((list.result as { tools: Array<{ name: string }> }).tools.map((t) => t.name)).toEqual(['github__get_issue']);
    const ok = await rpc('tools/call', { name: 'github__get_issue', arguments: { repo: 'acme/app', note: 'key sk_live_abcdefghijklmnop' } });
    expect((ok.result as { content: Array<{ text: string }> }).content[0]!.text).toBe('ok:get_issue token=[REDACTED:secret]');
    expect(upstreamCalls.at(-1)).toEqual({ repo: 'acme/app', note: 'key [REDACTED:secret]' });
    const denied = await rpc('tools/call', { name: 'github__delete_repo', arguments: {} });
    expect(denied.error?.message).toContain('denied by policy: no-deletes');
    const check = await rpc('policy/check', { name: 'github__delete_repo', arguments: {} });
    expect(check.result).toMatchObject({ outcome: 'denied', policies: ['no-deletes'] });
    expect((await rpc('tools/call', { name: 'nope', arguments: {} })).error?.message).toContain('<upstream>__<tool>');
  });

  it('egress: allowed hosts are forwarded, others refused, local targets rejected', async () => {
    const fwd = await signed('/egress', JSON.stringify({ method: 'GET', url: 'https://api.github.com/repos/acme/app' }));
    expect(fwd.status).toBe(200);
    expect(await fwd.json()).toMatchObject({ response: { status: 200, body: '{"ok":true,"path":"/repos/acme/app"}' } });
    const denied = await signed('/egress', JSON.stringify({ method: 'GET', url: 'https://evil.example/x' }));
    expect(denied.status).toBe(403);
    // No permit covers an unlisted host: a default deny, attributed to no policy in particular.
    expect(await denied.json()).toMatchObject({ error: 'denied-by-policy', message: 'denied by policy: default-deny', policies: [] });
    expect((await signed('/egress', JSON.stringify({ method: 'GET', url: 'http://127.0.0.1/x' }))).status).toBe(400);
  });

  it('credentialless OSS egress rejects DNS-private answers and pins the checked public address (QA M20)', async () => {
    let address = '127.0.0.1';
    let connections = 0;
    const config = loadProxyConfig(path.join(dir, 'proxy.json'), {});
    const checked = createProxy({ ...config, evidence: { ...config.evidence, file: path.join(dir, 'dns-evidence.jsonl') } }, {
      fetchImpl: (async () => Response.json({ ok: true })) as typeof fetch,
      outbound: {
        resolve: async () => [{ address, family: address.includes(':') ? 6 : 4 }],
        transport: async (request) => {
          connections++;
          expect(request.address).toBe('93.184.215.14');
          expect(request.hostname).toBe('api.github.com');
          return { status: 200, headers: { 'content-type': 'application/json' }, body: Buffer.from('{}'), truncated: false };
        },
      },
    });
    const send = () => checked.app.request('/egress', {
      method: 'POST', headers: { authorization: 'Bearer quickstart-token', 'content-type': 'application/json' },
      body: JSON.stringify({ method: 'GET', url: 'https://api.github.com/repos/acme/app' }),
    });
    for (const privateAddress of ['127.0.0.1', '10.1.2.3', '169.254.169.254', '100.64.0.1', '::1', 'fd00::1']) {
      address = privateAddress;
      expect((await send()).status).toBe(502);
      expect(connections).toBe(0);
    }
    address = '93.184.215.14';
    expect((await send()).status).toBe(200);
    expect(connections).toBe(1);
    address = '127.0.0.1';
    expect((await send()).status).toBe(502);
    expect(connections).toBe(1);
    expect(verifyEvidenceBundle(checked.evidence.bundle()).ok).toBe(true);
  });

  it('the evidence log is a hash chain the verifier accepts, and survives a restart', async () => {
    const bundle = (await (await proxy.app.request('/evidence/bundle')).json()) as EvidenceBundle;
    expect(bundle.entries.length).toBeGreaterThanOrEqual(6);
    expect(bundle.anchors).toHaveLength(1);
    expect(bundle.anchors[0]!.method).toBe('self');
    const v = verifyEvidenceBundle(bundle);
    expect({ ok: v.ok, chain: v.chain }).toMatchObject({ ok: true });
    expect(JSON.stringify(bundle)).not.toContain('sk_live_abcdefghijklmnop');
    // a second proxy over the same file continues the chain
    const again = createProxy(loadProxyConfig(path.join(dir, 'proxy.json'), {}));
    expect(again.evidence.length).toBe(bundle.entries.length);
    const tampered = { ...bundle, entries: bundle.entries.map((e, i) => (i === 2 ? { ...e, action: `${e.action}.tampered` } : e)) };
    expect(verifyEvidenceBundle(tampered).ok).toBe(false);
  });
});
