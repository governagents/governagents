/**
 * The hybrid proxy reads a pulled bundle only up to its size limit
 * (`controlPlane.maxBundleBytes`, default 8 MiB), refuses a larger reply or token as `too-large` and a reply that is
 * not JSON as `malformed` before parsing anything, and on every refusal keeps the policies of the bundle it applied,
 * says so (the reason, the time, the bundle kept) and shows it on `/healthz`. An expired bundle never replaces a
 * valid one, and `/policies/reload` never swaps a signed bundle's policies for the configuration file's.
 *
 * No database and no network: the control plane is a fake `fetch`, and every key is generated per run.
 */
import { beforeAll, describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { formatOfflineBundleKey, generateAgentKeypair, hybridPolicyHash, keyFingerprint, MAX_HYBRID_BUNDLE_BYTES, mintHybridBundle, offlineBundlePublicKey, signedHeaders, type HybridBundleClaims, type HybridBundlePolicy } from '@governagents/agent-identity';
import { loadProxyConfig } from '../src/config';
import { HYBRID_REPLY_ENVELOPE_BYTES, HybridLink, readCappedText } from '../src/hybrid';
import { createProxy } from '../src/server';

const HOUR = 3_600_000;
const SIGNING_PEM = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const SIGNING = offlineBundlePublicKey(SIGNING_PEM, 'limits-test');
const ALLOW_ALL: HybridBundlePolicy = { slug: 'tools', mode: 'enforce', cedar: 'permit(principal, action == SwaYantra::Action::"tool.call", resource);', version: 1, bindingId: 'b1' };
const NO_DELETES: HybridBundlePolicy = { slug: 'no-deletes', mode: 'enforce', cedar: 'forbid(principal, action == SwaYantra::Action::"tool.call", resource) when { resource.name like "delete_*" };', version: 1, bindingId: 'b2' };

const stream = (text: string, chunk = 4096) => new ReadableStream<Uint8Array>({
  start(c) {
    const bytes = new TextEncoder().encode(text);
    for (let i = 0; i < bytes.length; i += chunk) c.enqueue(bytes.slice(i, i + chunk));
    c.close();
  },
});

describe('readCappedText', () => {
  it('reads a body within the limit, refuses a declared or streamed body over it without reading the rest', async () => {
    expect(await readCappedText(new Response('hello'), 5)).toBe('hello');
    expect(await readCappedText(new Response('hello!'), 5)).toBeNull();
    // a declared length over the limit is refused before the body is read
    let pulled = 0;
    const lazy = new ReadableStream<Uint8Array>({ pull(c) { pulled++; c.enqueue(new Uint8Array(10)); } });
    expect(await readCappedText(new Response(lazy, { headers: { 'content-length': '1000000' } }), 100)).toBeNull();
    expect(pulled).toBeLessThanOrEqual(1);
    // a stream with no declared length stops at the first chunk past the limit
    expect(await readCappedText(new Response(stream('x'.repeat(50_000), 1000)), 10_000)).toBeNull();
    expect(await readCappedText(new Response(stream('é'.repeat(10))), 20)).toBe('é'.repeat(10));
    expect(await readCappedText(new Response(null), 10)).toBe('');
  });
});

describe('swayantra-proxy hybrid bundle limits and last known good', () => {
  const kp = generateAgentKeypair();
  const agentId = '00000000-0000-4000-8000-00000000cccc';
  let dir = '';
  let proxy: ReturnType<typeof createProxy>;
  let reply: () => Response = () => new Response('{}');
  const claims = (extra: Partial<HybridBundleClaims> = {}): HybridBundleClaims => {
    const policies = extra.policies ?? [ALLOW_ALL, NO_DELETES];
    const iat = Date.now();
    return { v: 1, typ: 'hybrid', kid: SIGNING.kid, tenant: '00000000-0000-4000-8000-0000000000cc', tenantSlug: 'acme', agent: agentId, agentKey: keyFingerprint(kp.publicKey), seq: 1, iat, exp: iat + 8 * HOUR, hash: hybridPolicyHash(policies), policies, ...extra };
  };
  const bundle = (extra: Partial<HybridBundleClaims> = {}) => mintHybridBundle(SIGNING_PEM, claims(extra)).token;
  const json = (body: unknown) => new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });
  const fetchImpl = (async () => reply()) as unknown as typeof fetch;
  const check = async (name: string) => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'policy/check', params: { name, arguments: {} } });
    const res = await proxy.app.request('/mcp', { method: 'POST', headers: { 'content-type': 'application/json', ...signedHeaders({ agentId, method: 'POST', path: '/mcp', body, privateKeyPem: kp.privateKeyPem }) }, body });
    return ((await res.json()) as { result: { outcome: string } }).result.outcome;
  };
  const link = (file: string, over: { maxBundleBytes?: number; now?: () => number; apply?: (p: unknown[]) => void } = {}) => {
    const cfg = loadProxyConfig(path.join(dir, 'proxy.json'), {}).controlPlane!;
    return new HybridLink({ ...cfg, ...(over.maxBundleBytes !== undefined ? { maxBundleBytes: over.maxBundleBytes } : {}) }, { fetchImpl, evidence: proxy.evidence, applyPolicies: over.apply ?? proxy.setPolicies, cursorFile: path.join(dir, file), log: () => {}, ...(over.now ? { now: over.now } : {}) });
  };

  beforeAll(() => {
    dir = mkdtempSync(path.join(tmpdir(), 'sy-hybrid-limits-'));
    writeFileSync(path.join(dir, 'agent.pem'), kp.privateKeyPem);
    writeFileSync(path.join(dir, 'proxy.json'), JSON.stringify({
      agents: [{ id: agentId, slug: 'bot', publicKey: kp.publicKey }],
      policies: [{ slug: 'local-only', cedar: 'permit(principal, action == SwaYantra::Action::"tool.call", resource) when { resource.name like "read_*" };', mode: 'enforce' }],
      upstreams: [{ name: 'github', url: 'http://upstream.invalid/mcp' }],
      controlPlane: { url: 'https://cp.example', tenantSlug: 'acme', agentId, privateKeyFile: './agent.pem', bundlePublicKeys: [formatOfflineBundleKey(SIGNING)] },
    }));
    proxy = createProxy(loadProxyConfig(path.join(dir, 'proxy.json'), {}), { fetchImpl });
  });

  it('the size limit is a config value with an 8 MiB default; a value that is not a positive whole number gives the default', () => {
    expect(loadProxyConfig(path.join(dir, 'proxy.json'), {}).controlPlane!.maxBundleBytes).toBe(MAX_HYBRID_BUNDLE_BYTES);
    const raw = JSON.parse(readFileSync(path.join(dir, 'proxy.json'), 'utf8')) as { controlPlane: Record<string, unknown> };
    for (const [value, expected] of [[32 * 1024 * 1024, 32 * 1024 * 1024], [0, MAX_HYBRID_BUNDLE_BYTES], [-5, MAX_HYBRID_BUNDLE_BYTES], [1.5, MAX_HYBRID_BUNDLE_BYTES], ['big', MAX_HYBRID_BUNDLE_BYTES]] as const) {
      const file = path.join(dir, `proxy-limit-${String(value)}.json`);
      writeFileSync(file, JSON.stringify({ ...raw, controlPlane: { ...raw.controlPlane, maxBundleBytes: value } }));
      expect(loadProxyConfig(file, {}).controlPlane!.maxBundleBytes).toBe(expected);
    }
  });

  it('refuses an oversized reply or token, a reply that is not JSON, a tampered, older or expired bundle; each time it keeps the last good bundle and says so', async () => {
    const l = link('cursor-limits.json', { maxBundleBytes: 4096 });
    reply = () => json({ bundle: bundle({ seq: 5 }), seq: 5 });
    expect(await l.pull()).toEqual({ changed: true, policies: 2, seq: 5 });
    expect(await check('github__delete_repo')).toBe('denied');
    expect(await check('github__write_file')).toBe('allowed');
    const big = 'x'.repeat(5000);
    const wider: HybridBundlePolicy[] = [{ ...ALLOW_ALL, version: 2 }];
    const [v, payload, sig] = bundle({ seq: 6, policies: wider }).split('.');
    const forged = JSON.parse(Buffer.from(payload!, 'base64url').toString('utf8')) as HybridBundleClaims;
    forged.seq = 7;
    const cases: Array<[string, () => Response, string]> = [
      // a reply over the limit plus the envelope allowance: refused before it is read in full
      ['oversized reply', () => new Response(stream(JSON.stringify({ bundle: 'y'.repeat(4096 + HYBRID_REPLY_ENVELOPE_BYTES + 10) }), 8192)), 'too-large'],
      ['oversized reply, declared', () => new Response('{}', { headers: { 'content-length': String(4096 + HYBRID_REPLY_ENVELOPE_BYTES + 1) } }), 'too-large'],
      // a token over the limit inside a reply under it: refused unparsed
      ['oversized token', () => json({ bundle: bundle({ seq: 6, policies: [{ ...ALLOW_ALL, cedar: `${ALLOW_ALL.cedar}\n// ${big}` }] }) }), 'too-large'],
      ['not JSON', () => new Response('<html>proxy error</html>'), 'malformed'],
      ['unsigned', () => json({ policies: wider }), 'unsigned'],
      ['tampered', () => json({ bundle: `${v}.${Buffer.from(JSON.stringify(forged)).toString('base64url')}.${sig}` }), 'signature'],
      ['older', () => json({ bundle: bundle({ seq: 4, policies: wider }) }), 'rolled-back'],
      ['expired', () => json({ bundle: bundle({ seq: 6, policies: wider, iat: Date.now() - 9 * HOUR, exp: Date.now() - HOUR }) }), 'expired'],
    ];
    for (const [name, answer, reason] of cases) {
      reply = answer;
      await expect(l.pull(), name).rejects.toThrow(new RegExp(`^bundle refused \\(${reason}\\).*nothing applied, the proxy keeps the policies of bundle 5$`));
      expect({ name, ...l.status }).toMatchObject({ name, lastRefusal: reason, bundleSeq: 5, policies: 2 });
      expect(Date.parse(l.status.lastRefusalAt!)).not.toBeNaN();
      expect({ name, outcome: await check('github__delete_repo') }).toEqual({ name, outcome: 'denied' });
    }
    // a good bundle clears the refusal
    reply = () => json({ bundle: bundle({ seq: 6, policies: wider }) });
    expect(await l.pull()).toEqual({ changed: true, policies: 1, seq: 6 });
    expect(l.status).toMatchObject({ lastRefusal: null, lastRefusalAt: null, bundleSeq: 6 });
    expect(await check('github__delete_repo')).toBe('allowed');
  });

  it('an operator can raise the limit: a bundle over the default size verifies under a larger maxBundleBytes', async () => {
    // base64url makes the token about 4/3 of the claims: a comment of 0.752 of the limit puts the token just over it
    const huge: HybridBundlePolicy[] = [{ ...ALLOW_ALL, cedar: `${ALLOW_ALL.cedar}\n// ${'z'.repeat(Math.ceil(MAX_HYBRID_BUNDLE_BYTES * 0.752))}` }];
    const token = bundle({ seq: 9, policies: huge });
    expect(token.length).toBeGreaterThan(MAX_HYBRID_BUNDLE_BYTES);
    expect(token.length).toBeLessThan(MAX_HYBRID_BUNDLE_BYTES + HYBRID_REPLY_ENVELOPE_BYTES);
    reply = () => json({ bundle: token });
    const applied: number[] = [];
    await expect(link('cursor-default.json', { apply: (p) => applied.push(p.length) }).pull()).rejects.toThrow(/^bundle refused \(too-large\): the token is larger/);
    expect(applied).toEqual([]);
    expect(await link('cursor-raised.json', { maxBundleBytes: 2 * MAX_HYBRID_BUNDLE_BYTES, apply: (p) => applied.push(p.length) }).pull()).toMatchObject({ changed: true, seq: 9 });
    expect(applied).toEqual([1]);
  });

  it('past its expiry the applied bundle stays in force and is reported stale; /healthz shows the status, never the error text', async () => {
    let now = Date.now();
    const l = link('cursor-health.json', { now: () => now });
    proxy.attachHybridStatus(() => l.publicStatus());
    reply = () => json({ bundle: bundle({ seq: 20, policies: [ALLOW_ALL, NO_DELETES] }) });
    await l.start();
    l.stop();
    now += 9 * HOUR;
    reply = () => new Response('<html>secret upstream page</html>');
    await l.start();
    l.stop();
    expect(l.status).toMatchObject({ bundleSeq: 20, bundleStale: true, lastRefusal: 'malformed' });
    expect(l.status.lastError).toMatch(/^pull: bundle refused \(malformed\).*bundle 20 \(past its expiry\)$/);
    const health = (await (await proxy.app.request('/healthz')).json()) as { policies: Array<{ slug: string }>; hybrid: Record<string, unknown> };
    expect(health.policies.map((p) => p.slug).sort()).toEqual(['no-deletes', 'tools']);
    expect(health.hybrid).toMatchObject({ bundleSeq: 20, bundleStale: true, lastRefusal: 'malformed', failing: true });
    expect(JSON.stringify(health)).not.toContain('secret upstream page');
    expect(await check('github__delete_repo')).toBe('denied');
  });

  it('/policies/reload re-compiles the policies in force: it never swaps a signed bundle for the configuration file', async () => {
    const l = link('cursor-reload.json');
    reply = () => json({ bundle: bundle({ seq: 30, policies: [ALLOW_ALL] }) });
    await l.pull();
    expect(await check('github__write_file')).toBe('allowed');
    const res = await proxy.app.request('/policies/reload', { method: 'POST' });
    expect(res.status).toBe(200);
    // the file's policy allows read_* only; the bundle's allows every tool call
    expect(await check('github__write_file')).toBe('allowed');
    const listed = (await (await proxy.app.request('/policies')).json()) as { policies: Array<{ slug: string }> };
    expect(listed.policies.map((p) => p.slug)).toEqual(['tools']);
  });
});
