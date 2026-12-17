/**
 * The open-source proxy's egress sizes come from its config file: `egress.maxRequestBodyBytes` and
 * `egress.maxResponseBytes`, 5 MiB each by default. A body over its limit answers 400 naming the setting; a response
 * over its limit is cut to it and marked truncated; a value that is not a positive whole number gives the default with
 * a warning. No network: the destination guard and the transport are fakes.
 */
import { describe, expect, it } from 'bun:test';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { EGRESS_MAX_BODY_BYTES, EGRESS_MAX_RESPONSE_BYTES } from '@governagents/policy';
import { egressSize, loadProxyConfig } from '../src/config';
import { createProxy } from '../src/server';

const RESPONSE = 'x'.repeat(100);

function proxyWith(egress: Record<string, unknown>) {
  const dir = mkdtempSync(path.join(tmpdir(), 'sy-proxy-sizes-'));
  writeFileSync(path.join(dir, 'egress.cedar'), 'permit(principal, action == SwaYantra::Action::"http.request", resource);');
  writeFileSync(path.join(dir, 'proxy.json'), JSON.stringify({ token: 'sizes-token', policies: [{ slug: 'egress', file: './egress.cedar', mode: 'enforce' }], egress, evidence: { file: './evidence.jsonl', keyId: 'test' } }));
  const config = loadProxyConfig(path.join(dir, 'proxy.json'), {});
  const proxy = createProxy(config, {
    outbound: {
      resolve: async () => [{ address: '93.184.215.14', family: 4 }],
      transport: async () => ({ status: 200, headers: { 'content-type': 'text/plain' }, body: Buffer.from(RESPONSE), truncated: false }),
    },
  });
  const send = (body: Record<string, unknown>) => proxy.app.request('/egress', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer sizes-token' }, body: JSON.stringify(body) });
  return { config, send };
}

describe('egress sizes from the proxy config file', () => {
  it('defaults to 5 MiB each when the file names none', () => {
    const { config } = proxyWith({ enabled: true });
    expect(config.egress).toEqual({ enabled: true, maxRequestBodyBytes: EGRESS_MAX_BODY_BYTES, maxResponseBytes: EGRESS_MAX_RESPONSE_BYTES });
    expect(EGRESS_MAX_BODY_BYTES).toBe(5 * 1024 * 1024);
  });

  it('takes the sizes from the file', () => {
    expect(proxyWith({ maxRequestBodyBytes: 64, maxResponseBytes: 10 }).config.egress).toEqual({ enabled: true, maxRequestBodyBytes: 64, maxResponseBytes: 10 });
    expect(proxyWith({ enabled: false, maxRequestBodyBytes: 20 * 1024 * 1024 }).config.egress).toMatchObject({ enabled: false, maxRequestBodyBytes: 20 * 1024 * 1024 });
  });

  it('a value that is not a positive whole number gives the default, with a warning', () => {
    const warnings: string[] = [];
    for (const bad of [0, -1, 1.5, '1024', true, Number.MAX_VALUE]) expect(egressSize('maxResponseBytes', bad, 99, (l) => warnings.push(l))).toBe(99);
    expect(warnings).toHaveLength(6);
    expect(warnings[0]).toContain('egress.maxResponseBytes');
    expect(egressSize('maxResponseBytes', undefined, 99, (l) => warnings.push(l))).toBe(99);
    expect(egressSize('maxResponseBytes', null, 99, (l) => warnings.push(l))).toBe(99);
    expect(warnings).toHaveLength(6);
  });

  it('a request body over the configured size answers 400 naming the setting; one within it is forwarded', async () => {
    const { send } = proxyWith({ maxRequestBodyBytes: 64 });
    const over = await send({ method: 'POST', url: 'https://api.example.com/items', body: 'y'.repeat(65) });
    expect(over.status).toBe(400);
    expect(await over.json()).toMatchObject({ error: 'invalid-request', limit: 64, setting: 'egress.maxRequestBodyBytes' });
    const within = await send({ method: 'POST', url: 'https://api.example.com/items', body: 'y'.repeat(64) });
    expect(within.status).toBe(200);
  });

  it('the same body is forwarded under the 5 MiB default', async () => {
    expect((await proxyWith({}).send({ method: 'POST', url: 'https://api.example.com/items', body: 'y'.repeat(65) })).status).toBe(200);
  });

  it('a response over the configured size is cut to it and marked truncated', async () => {
    const small = await (await proxyWith({ maxResponseBytes: 10 }).send({ method: 'GET', url: 'https://api.example.com/items' })).json() as { response: { body: string; truncated: boolean; bytes: number } };
    // The destination guard stops reading at the limit, so the proxy holds only those bytes.
    expect(small.response).toMatchObject({ body: 'x'.repeat(10), truncated: true, bytes: 10 });
    const whole = await (await proxyWith({}).send({ method: 'GET', url: 'https://api.example.com/items' })).json() as { response: { body: string; truncated: boolean } };
    expect(whole.response).toMatchObject({ body: RESPONSE, truncated: false });
  });
});
