/** A call that cannot be taken back and got no usable answer is marked in the reply and the evidence, and is never sent twice. */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { loadProxyConfig } from '../src/config';
import { createProxy, unknownToolOutcome } from '../src/server';

describe('outcome unknown in the open proxy', () => {
  let dir = '';
  let proxy: ReturnType<typeof createProxy>;
  let answer: () => Response = () => new Response('x', { status: 504 });
  const sent: string[] = [];
  const headers = { authorization: 'Bearer quickstart-token', 'content-type': 'application/json' };
  beforeAll(() => {
    dir = mkdtempSync(path.join(tmpdir(), 'ga-proxy-outcome-'));
    writeFileSync(path.join(dir, 'all.cedar'), 'permit(principal, action, resource);');
    writeFileSync(path.join(dir, 'proxy.json'), JSON.stringify({ token: 'quickstart-token', policies: [{ slug: 'all', file: './all.cedar', mode: 'enforce' }], upstreams: [{ name: 'hosting', url: 'http://hosting.example/mcp' }], evidence: { file: './evidence.jsonl', keyId: 'test' } }));
    proxy = createProxy(loadProxyConfig(path.join(dir, 'proxy.json'), {}), {
      fetchImpl: (async (_url: unknown, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body)) as { id: unknown; method: string; params?: { name: string } };
        if (body.method === 'tools/list') return Response.json({ jsonrpc: '2.0', id: body.id, result: { tools: [{ name: 'delete_site', inputSchema: {} }, { name: 'update_site', inputSchema: {} }] } });
        sent.push(body.params!.name);
        return answer();
      }) as unknown as typeof fetch,
      outbound: { resolve: async () => [{ address: '93.184.215.14', family: 4 }], transport: async (req) => { sent.push(req.method); return { status: 504, headers: {}, body: Buffer.from(''), truncated: false }; } },
    });
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const call = async (name: string) => (await (await proxy.app.request('/mcp', { method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: `hosting__${name}`, arguments: {} } }) })).json()) as { error: { message: string; data: { outcomeUnknown?: boolean } } };
  const entries = (action: string) => proxy.evidence.bundle().entries.filter((e) => e.action === action);

  it('a delete answered by a gateway timeout is marked, once sent; an ordinary tool and a plain error are not', async () => {
    const lost = await call('delete_site');
    expect(lost.error.data.outcomeUnknown).toBe(true);
    expect(lost.error.message).toContain('it may have taken effect');
    expect(sent).toEqual(['delete_site']);
    expect(entries('tool.error')).toHaveLength(1);
    expect((await call('update_site')).error.data.outcomeUnknown).toBeUndefined();
    answer = () => new Response('x', { status: 500 });
    expect((await call('delete_site')).error.data.outcomeUnknown).toBeUndefined();
  });

  it('a web request that deletes is marked too; a read is not', async () => {
    const web = async (method: string) => (await (await proxy.app.request('/egress', { method: 'POST', headers, body: JSON.stringify({ method, url: 'https://api.example.com/sites/1' }) })).json()) as { outcomeUnknown?: string };
    expect((await web('DELETE')).outcomeUnknown).toContain('did not send it again');
    expect((await web('GET')).outcomeUnknown).toBeUndefined();
  });

  it('a failure in front of the send is certain', () => {
    expect(unknownToolOutcome('delete_site', Object.assign(new Error('Unable to connect'), { code: 'ConnectionRefused' }))).toBeNull();
    expect(unknownToolOutcome('delete_site', new Error('upstream MCP error -32602: bad arguments'))).toBeNull();
    expect(unknownToolOutcome('delete_site', Object.assign(new Error('socket closed'), { code: 'ECONNRESET' }))).toContain('outcome is unknown');
    expect(unknownToolOutcome('merge_pull_request', null)).toContain('outcome is unknown');
  });
});
