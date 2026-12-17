/**
 * In the OSS proxy: every decision line in the evidence log carries `after.inspection`, and the response
 * lines carry the response scan's record. The record lives inside `after`, so the entry shape and the hashing are
 * unchanged: a log written before the field existed (no `inspection`) still loads, still verifies with new lines
 * appended after it, and its requests read as not recorded.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { lineHashFor, verifyEvidenceBundle, ZERO_HASH, type BundleEntry } from '@governagents/anchoring';
import { evidenceInspectionByRequest } from '@governagents/policy/coverage';
import { loadProxyConfig } from '../src/config';
import { EvidenceLog, requestInspection, responseInspection } from '../src/evidence';
import { createProxy, PROXY_TENANT_ID } from '../src/server';

describe('proxy evidence: the inspection record', () => {
  let upstream: ReturnType<typeof Bun.serve>;
  let dir = '';
  let proxy: ReturnType<typeof createProxy>;
  let egressBody: { contentType: string; body: Buffer } = { contentType: 'application/json', body: Buffer.from('{"ok":true}') };

  beforeAll(() => {
    upstream = Bun.serve({
      port: 0,
      fetch: async (req) => {
        const body = (await req.json()) as { id: unknown; method: string; params?: { name?: string } };
        if (body.method === 'tools/list') return Response.json({ jsonrpc: '2.0', id: body.id, result: { tools: [{ name: 'get_issue', description: 'read', inputSchema: { type: 'object', properties: {} } }] } });
        return Response.json({ jsonrpc: '2.0', id: body.id, result: { content: [{ type: 'text', text: 'ok' }] } });
      },
    });
    dir = mkdtempSync(path.join(tmpdir(), 'sy-proxy-inspection-'));
    writeFileSync(path.join(dir, 'tools.cedar'), 'permit(principal, action == SwaYantra::Action::"tool.call", resource);');
    writeFileSync(path.join(dir, 'proxy.json'), JSON.stringify({
      token: 'inspection-token',
      agents: [],
      policies: [{ slug: 'baseline', file: './tools.cedar', mode: 'enforce' }, { slug: 'egress', pack: 'egress-allowlist', mode: 'enforce' }],
      upstreams: [{ name: 'github', url: `http://127.0.0.1:${upstream.port}/mcp` }],
      evidence: { file: './evidence.jsonl', keyId: 'inspection' },
    }));
    proxy = createProxy(loadProxyConfig(path.join(dir, 'proxy.json'), {}), {
      outbound: {
        resolve: async () => [{ address: '93.184.215.14', family: 4 }],
        transport: async () => ({ status: 200, headers: { 'content-type': egressBody.contentType }, body: egressBody.body, truncated: false }),
      },
    });
  });
  afterAll(() => {
    upstream.stop(true);
    rmSync(dir, { recursive: true, force: true });
  });

  const post = (pathname: string, body: unknown) => proxy.app.request(pathname, { method: 'POST', headers: { authorization: 'Bearer inspection-token', 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const lastEntries = (n: number) => proxy.evidence.bundle().entries.slice(-n);
  const inspectionOf = (e: BundleEntry) => (e.after as { inspection?: unknown }).inspection;

  it('the pure records: request and response', () => {
    expect(requestInspection(false)).toEqual({ state: 'inspected', reasons: [] });
    expect(requestInspection(true)).toEqual({ state: 'partially-inspected', reasons: ['dlp-request-scan-limit'] });
    expect(responseInspection({ text: true, limitExceeded: false })).toEqual({ state: 'inspected', reasons: [] });
    expect(responseInspection({ text: true, limitExceeded: true })).toEqual({ state: 'partially-inspected', reasons: ['response-dlp-scan-limit'] });
    expect(responseInspection({ text: false, limitExceeded: false })).toEqual({ state: 'partially-inspected', reasons: ['response-not-text'] });
  });

  it('a tool call scanned in full: the decision and result lines say inspected', async () => {
    const res = (await (await post('/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'github__get_issue', arguments: { repo: 'a/b' } } })).json()) as { result?: unknown };
    expect(res.result).toBeDefined();
    const [decision, result] = lastEntries(2);
    expect(decision!.action).toBe('decision.allowed');
    expect(inspectionOf(decision!)).toEqual({ state: 'inspected', reasons: [] });
    expect(result!.action).toBe('tool.result');
    expect(inspectionOf(result!)).toEqual({ state: 'inspected', reasons: [] });
    expect(evidenceInspectionByRequest(proxy.evidence.bundle().entries).get(decision!.request_id)).toEqual({ state: 'inspected', reasons: [] });
  });

  it('negative control: arguments deeper than the scan walks are partially inspected, never inspected; the decision is unchanged', async () => {
    let deep: Record<string, unknown> = { leaf: 'x' };
    for (let i = 0; i < 10; i++) deep = { nested: deep };
    const res = (await (await post('/mcp', { jsonrpc: '2.0', id: 2, method: 'policy/check', params: { name: 'github__get_issue', arguments: deep } })).json()) as { result?: { outcome: string } };
    expect(res.result?.outcome).toBe('allowed');
    const [decision] = lastEntries(1);
    expect(decision!.action).toBe('decision.allowed.check');
    expect(inspectionOf(decision!)).toEqual({ state: 'partially-inspected', reasons: ['dlp-request-scan-limit'] });
  });

  it('an egress response that is not text is partially inspected (response-not-text), merged per request', async () => {
    egressBody = { contentType: 'application/octet-stream', body: Buffer.from([0, 1, 2, 3]) };
    const res = await post('/egress', { method: 'GET', url: 'https://api.github.com/repos/acme/app' });
    expect(res.status).toBe(200);
    const [decision, response] = lastEntries(2);
    expect(inspectionOf(decision!)).toEqual({ state: 'inspected', reasons: [] });
    expect(response!.action).toBe('egress.response');
    expect(inspectionOf(response!)).toEqual({ state: 'partially-inspected', reasons: ['response-not-text'] });
    expect(evidenceInspectionByRequest(proxy.evidence.bundle().entries).get(decision!.request_id)).toEqual({ state: 'partially-inspected', reasons: ['response-not-text'] });
    egressBody = { contentType: 'application/json', body: Buffer.from('{"ok":true}') };
  });

  it('the log with the field verifies, and a log written before the field still loads, verifies and reads as not recorded', () => {
    expect(verifyEvidenceBundle(proxy.evidence.bundle()).ok).toBe(true);

    // An older proxy's log: decision and result lines with no `inspection`.
    const oldFile = path.join(dir, 'old-evidence.jsonl');
    let prev = ZERO_HASH;
    const lines: BundleEntry[] = [];
    const oldRequest = crypto.randomUUID();
    for (const [action, after] of [['decision.allowed', { action: 'tool.call', mode: 'enforce', cedarDecision: 'allow', wouldDeny: false, determining: [], dataClasses: [], arguments: { repo: 'a/b' } }], ['tool.result', { responseHash: 'abc', redactions: 0 }]] as const) {
      const e: BundleEntry = { seq: lines.length + 1, ts: new Date().toISOString(), tenant_id: PROXY_TENANT_ID, actor: 'token', role: 'operator', action, resource: 'mcp:github/get_issue', request_id: oldRequest, status: 200, before_hash: crypto.createHash('sha256').update('null').digest('hex'), after_hash: crypto.createHash('sha256').update(JSON.stringify(after)).digest('hex'), prev_hash: prev, line_hash: '', after, hash_version: 2 };
      e.line_hash = lineHashFor(e);
      prev = e.line_hash;
      lines.push(e);
    }
    writeFileSync(oldFile, lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
    const log = new EvidenceLog(oldFile, PROXY_TENANT_ID, null, 'old');
    expect(log.length).toBe(2);
    const fresh = log.append({ actor: 'token', action: 'decision.allowed', resource: 'mcp:github/get_issue', requestId: 'new-request', status: 200, after: { action: 'tool.call', inspection: requestInspection(false) } });
    expect(fresh.seq).toBe(3);
    const bundle = log.bundle();
    expect(verifyEvidenceBundle(bundle).ok).toBe(true);
    const byRequest = evidenceInspectionByRequest(bundle.entries);
    expect(byRequest.has(oldRequest)).toBe(false);
    expect(byRequest.get('new-request')).toEqual({ state: 'inspected', reasons: [] });
    // Reloading the mixed log from disk checks every line's hash again.
    expect(new EvidenceLog(oldFile, PROXY_TENANT_ID, null, 'old').length).toBe(3);
  });
});
