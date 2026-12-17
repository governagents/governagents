/**
 * Hybrid mode: the proxy pulls its policy bundle from a control
 * plane and pushes its evidence log there, both requests signed with the
 * proxy's agent key. A pull only re-compiles when the bundle hash changes;
 * a push advances a durable cursor only when the control plane acknowledged.
 *
 * The bundle is a signed `syb1` token (`typ: "hybrid"`).
 * The proxy applies it only when it verifies against the pinned key, names
 * this tenant, agent and agent key, has not expired, and its sequence is not
 * below the highest one seen (kept on disk across restarts); an unsigned,
 * forged, expired or lower-sequence bundle is not applied. Every key here is
 * generated per run.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { formatOfflineBundleKey, generateAgentKeypair, hybridPolicyHash, keyFingerprint, mintHybridBundle, offlineBundlePublicKey, signedHeaders, verifySignedRequest, type HybridBundleClaims, type HybridBundlePolicy } from '@governagents/agent-identity';
import { verifyEvidenceBundle, type EvidenceBundle } from '@governagents/anchoring';
import { loadProxyConfig } from '../src/config';
import { HybridLink } from '../src/hybrid';
import { createProxy } from '../src/server';

const HOUR = 3_600_000;
const SIGNING_PEM = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const SIGNING = offlineBundlePublicKey(SIGNING_PEM, 'hybrid-test');
const OTHER_PEM = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

describe('swayantra-proxy hybrid link', () => {
  const kp = generateAgentKeypair();
  const agentId = '00000000-0000-4000-8000-00000000aaaa';
  let dir = '';
  let proxy: ReturnType<typeof createProxy>;
  const cp = { pulls: 0, pushes: 0, lastPushBody: null as null | { bundle: EvidenceBundle; signer: { keyId: string; publicKey: string } }, seq: 1, policies: [{ slug: 'tools', mode: 'enforce', cedar: 'permit(principal, action == SwaYantra::Action::"tool.call", resource);', version: 1, bindingId: 'b1' }] as HybridBundlePolicy[], failPush: false, sigOk: true, override: null as null | (() => unknown) };
  /** What the control plane signs for this proxy now. */
  const claims = (extra: Partial<HybridBundleClaims> = {}): HybridBundleClaims => {
    const policies = extra.policies ?? cp.policies;
    const iat = Date.now();
    return { v: 1, typ: 'hybrid', kid: SIGNING.kid, tenant: '00000000-0000-4000-8000-0000000000aa', tenantSlug: 'acme', agent: agentId, agentKey: keyFingerprint(kp.publicKey), seq: cp.seq, iat, exp: iat + 8 * HOUR, hash: hybridPolicyHash(policies), policies, ...extra };
  };
  const signedBundle = (extra: Partial<HybridBundleClaims> = {}, pem = SIGNING_PEM) => mintHybridBundle(pem, claims(extra)).token;
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    const u = new URL(String(url));
    const headers = new Headers(init?.headers);
    const body = typeof init?.body === 'string' ? init.body : '';
    const v = verifySignedRequest({ method: init?.method ?? 'GET', path: u.pathname, body, header: (n) => headers.get(n) ?? undefined, publicKey: kp.publicKey });
    cp.sigOk = cp.sigOk && v.ok;
    if (!v.ok) return new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 });
    if (u.pathname === '/t/acme/hybrid/bundle') { cp.pulls++; return new Response(JSON.stringify(cp.override ? cp.override() : { bundle: signedBundle(), seq: cp.seq }), { headers: { 'content-type': 'application/json' } }); }
    if (u.pathname === '/t/acme/hybrid/evidence') {
      cp.pushes++;
      if (cp.failPush) return new Response('down', { status: 503 });
      cp.lastPushBody = JSON.parse(body);
      return new Response(JSON.stringify({ accepted: cp.lastPushBody!.bundle.entries.length, toSeq: cp.lastPushBody!.bundle.range.toSeq }), { headers: { 'content-type': 'application/json' } });
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;

  beforeAll(() => {
    dir = mkdtempSync(path.join(tmpdir(), 'sy-hybrid-'));
    writeFileSync(path.join(dir, 'agent.pem'), kp.privateKeyPem);
    writeFileSync(path.join(dir, 'proxy.json'), JSON.stringify({
      agents: [{ id: agentId, slug: 'bot', publicKey: kp.publicKey }],
      policies: [{ slug: 'local-only', cedar: 'permit(principal, action == SwaYantra::Action::"tool.call", resource) when { resource.name like "read_*" };', mode: 'enforce' }],
      upstreams: [{ name: 'github', url: 'http://upstream.invalid/mcp' }], // policy/check never reaches it
      controlPlane: { url: 'https://cp.example', tenantSlug: 'acme', agentId, privateKeyFile: './agent.pem', pullIntervalSeconds: 1, pushIntervalSeconds: 1, batchSize: 2, bundlePublicKeys: [formatOfflineBundleKey(SIGNING)] },
    }));
    proxy = createProxy(loadProxyConfig(path.join(dir, 'proxy.json'), {}), { fetchImpl });
  });
  afterAll(() => { /* nothing listening */ });

  const check = async (name: string) => {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'policy/check', params: { name, arguments: {} } });
    const res = await proxy.app.request('/mcp', { method: 'POST', headers: { 'content-type': 'application/json', ...signedHeaders({ agentId, method: 'POST', path: '/mcp', body, privateKeyPem: kp.privateKeyPem }) }, body });
    return ((await res.json()) as { result: { outcome: string } }).result;
  };

  it('pulls the bundle with a signed request and applies it only when the hash changes', async () => {
    const config = loadProxyConfig(path.join(dir, 'proxy.json'), {});
    expect(config.controlPlane).toMatchObject({ url: 'https://cp.example', tenantSlug: 'acme', pullIntervalMs: 5000, pushIntervalMs: 5000, batchSize: 2, bundlePublicKeys: [SIGNING] });
    expect((await check('github__delete_repo')).outcome).toBe('denied'); // local policy: only read_*
    const link = new HybridLink(config.controlPlane!, { fetchImpl, evidence: proxy.evidence, applyPolicies: proxy.setPolicies, cursorFile: path.join(dir, 'cursor.json'), log: () => {} });
    expect(await link.pull()).toEqual({ changed: true, policies: 1, seq: 1 });
    expect(cp.sigOk).toBe(true);
    expect((await check('github__delete_repo')).outcome).toBe('allowed'); // control-plane bundle: permit all tool calls
    expect(await link.pull()).toEqual({ changed: false, policies: 1, seq: 1 });
    cp.seq = 2;
    cp.policies = [{ slug: 'tools', mode: 'enforce', cedar: 'permit(principal, action == SwaYantra::Action::"tool.call", resource);', version: 1, bindingId: 'b1' }, { slug: 'no-deletes', mode: 'approve', cedar: 'forbid(principal, action == SwaYantra::Action::"tool.call", resource) when { resource.name like "delete_*" };', version: 3, bindingId: 'b2' }];
    expect(await link.pull()).toEqual({ changed: true, policies: 2, seq: 2 });
    expect((await check('github__delete_repo')).outcome).toBe('denied'); // approve mode has nobody to ask here: enforced
    expect((await check('github__read_repo')).outcome).toBe('allowed');
    expect(cp.pulls).toBe(3);
    expect(link.status).toMatchObject({ bundleSeq: 2, lastRefusal: null, bundleStale: false });
    // the high-water mark and the applied token are on disk, mode 0600
    const stateFile = path.join(dir, 'cursor.json.bundle');
    expect(JSON.parse(readFileSync(stateFile, 'utf8'))).toMatchObject({ seq: 2, hash: hybridPolicyHash(cp.policies) });
    expect(statSync(stateFile).mode & 0o777).toBe(0o600);
  });

  it('never applies an unsigned, forged, foreign, expired or lower-sequence bundle; the policies it holds stay', async () => {
    const config = loadProxyConfig(path.join(dir, 'proxy.json'), {});
    const cursorFile = path.join(dir, 'cursor-refuse.json');
    const applied: number[] = [];
    const link = new HybridLink(config.controlPlane!, { fetchImpl, evidence: proxy.evidence, applyPolicies: (p) => { applied.push(p.length); proxy.setPolicies(p); }, cursorFile, log: () => {} });
    cp.seq = 5;
    cp.override = null;
    expect((await link.pull()).seq).toBe(5);
    expect(applied).toEqual([2]);
    const before = await check('github__delete_repo');
    const wider: HybridBundlePolicy[] = [{ slug: 'tools', mode: 'enforce', cedar: 'permit(principal, action == SwaYantra::Action::"tool.call", resource);', version: 9, bindingId: 'b1' }];
    const cases: Array<[string, () => unknown, RegExp]> = [
      // the unsigned answer
      ['unsigned', () => ({ generatedAt: new Date().toISOString(), hash: 'h9', policies: wider }), /refused \(unsigned\)/],
      // signed by a key the proxy does not pin, under the pinned kid
      ['forged', () => ({ bundle: signedBundle({ seq: 6, policies: wider }, OTHER_PEM) }), /refused \(signature\)/],
      // a bundle for another agent or tenant
      ['foreign agent', () => ({ bundle: signedBundle({ seq: 6, policies: wider, agent: '00000000-0000-4000-8000-00000000bbbb' }) }), /refused \(wrong-agent\)/],
      ['foreign tenant', () => ({ bundle: signedBundle({ seq: 6, policies: wider, tenantSlug: 'other' }) }), /refused \(wrong-tenant\)/],
      // expired: issued 9 hours ago, valid for 8
      ['expired', () => ({ bundle: signedBundle({ seq: 6, policies: wider, iat: Date.now() - 9 * HOUR, exp: Date.now() - HOUR }) }), /refused \(expired\)/],
      // an older policy set replayed: lower sequence
      ['rolled back', () => ({ bundle: signedBundle({ seq: 4, policies: wider }) }), /refused \(rolled-back\)/],
      // the same sequence with a different set
      ['sequence reused', () => ({ bundle: signedBundle({ seq: 5, policies: wider }) }), /refused \(sequence-reused\)/],
    ];
    for (const [name, answer, reason] of cases) {
      cp.override = answer;
      await expect(link.pull(), name).rejects.toThrow(reason);
      expect({ name, applied: applied.length }).toEqual({ name, applied: 1 });
      expect((await check('github__delete_repo')).outcome).toBe(before.outcome);
    }
    expect(link.status.lastRefusal).toBe('sequence-reused');
    // start() records the refusal as lastError without throwing
    cp.override = cases[1]![1];
    await link.start();
    link.stop();
    expect(link.status.lastError).toMatch(/^pull: bundle refused \(signature\)/);
    cp.override = null;
    expect(JSON.parse(readFileSync(`${cursorFile}.bundle`, 'utf8')).seq).toBe(5);
  });

  it('keeps the high-water mark across a restart, and re-applies the stored bundle, past its expiry marked stale', async () => {
    const config = loadProxyConfig(path.join(dir, 'proxy.json'), {});
    const cursorFile = path.join(dir, 'cursor-restart.json');
    cp.override = null;
    cp.seq = 7;
    const first = new HybridLink(config.controlPlane!, { fetchImpl, evidence: proxy.evidence, applyPolicies: proxy.setPolicies, cursorFile, log: () => {} });
    expect((await first.pull()).seq).toBe(7);
    // a new process: an older bundle is still refused, the stored one is re-applied
    const applied: number[] = [];
    const second = new HybridLink(config.controlPlane!, { fetchImpl, evidence: proxy.evidence, applyPolicies: (p) => applied.push(p.length), cursorFile, log: () => {} });
    expect(second.restore()).toBe(true);
    expect(applied).toEqual([cp.policies.length]);
    cp.override = () => ({ bundle: signedBundle({ seq: 6 }) });
    await expect(second.pull()).rejects.toThrow(/rolled-back/);
    // Past its expiry the stored bundle is still re-applied, marked stale (never the file's policies)
    const later = new HybridLink(config.controlPlane!, { fetchImpl, evidence: proxy.evidence, applyPolicies: (p) => applied.push(p.length), cursorFile, log: () => {}, now: () => Date.now() + 9 * HOUR });
    expect(later.restore()).toBe(true);
    expect(applied).toEqual([cp.policies.length, cp.policies.length]);
    expect(later.status).toMatchObject({ bundleSeq: 7, bundleStale: true, policySource: 'signed-bundle', restoreRefusal: null });
    cp.override = null;
  });

  it('hybrid mode needs the bundle-signing key pinned in the config', () => {
    const file = path.join(dir, 'proxy-nokeys.json');
    const raw = JSON.parse(readFileSync(path.join(dir, 'proxy.json'), 'utf8')) as { controlPlane: Record<string, unknown> };
    writeFileSync(file, JSON.stringify({ ...raw, controlPlane: { ...raw.controlPlane, bundlePublicKeys: undefined } }));
    expect(() => loadProxyConfig(file, {})).toThrow(/bundlePublicKeys/);
    writeFileSync(file, JSON.stringify({ ...raw, controlPlane: { ...raw.controlPlane, bundlePublicKeys: ['not-a-key'] } }));
    expect(() => loadProxyConfig(file, {})).toThrow(/bundlePublicKeys/);
  });

  it('start() pulls immediately, keeps looping on timers, records errors without throwing, and stop() clears the timers', async () => {
    const config = loadProxyConfig(path.join(dir, 'proxy.json'), {});
    const logs: string[] = [];
    const down = (async () => { throw new Error('ECONNREFUSED'); }) as typeof fetch;
    const failing = new HybridLink(config.controlPlane!, { fetchImpl: down, evidence: proxy.evidence, applyPolicies: proxy.setPolicies, cursorFile: path.join(dir, 'cursor-start.json'), log: (l) => logs.push(l) });
    await failing.start();
    expect(failing.status.lastError).toBe('pull: ECONNREFUSED');
    expect(logs.some((l) => l.includes('hybrid pull: ECONNREFUSED'))).toBe(true);
    failing.stop();
    failing.stop(); // idempotent
    const healthy = new HybridLink(config.controlPlane!, { fetchImpl, evidence: proxy.evidence, applyPolicies: proxy.setPolicies, cursorFile: path.join(dir, 'cursor-start-healthy.json'), log: () => {} });
    await healthy.start();
    expect(healthy.status.lastPullAt).not.toBeNull();
    expect(healthy.status.lastError).toBeNull();
    expect(healthy.status.policies).toBe(cp.policies.length);
    healthy.stop();
  });

  it('pushes evidence in batches, keeps a durable cursor, and holds the cursor when the control plane fails', async () => {
    const config = loadProxyConfig(path.join(dir, 'proxy.json'), {});
    const link = new HybridLink(config.controlPlane!, { fetchImpl, evidence: proxy.evidence, applyPolicies: proxy.setPolicies, cursorFile: path.join(dir, 'cursor.json'), log: () => {} });
    const total = proxy.evidence.length;
    expect(total).toBeGreaterThanOrEqual(4);
    const first = await link.push();
    expect(first).toEqual({ pushed: 2, toSeq: 2 });
    expect(cp.lastPushBody!.signer).toEqual({ keyId: proxy.evidence.keyId, publicKey: proxy.evidence.publicKey });
    expect(verifyEvidenceBundle(cp.lastPushBody!.bundle).ok).toBe(true);
    expect(cp.lastPushBody!.bundle.entries.map((e) => e.seq)).toEqual([1, 2]);
    expect(JSON.parse(readFileSync(path.join(dir, 'cursor.json'), 'utf8')).lastPushedSeq).toBe(2);
    cp.failPush = true;
    await expect(link.push()).rejects.toThrow(/HTTP 503/);
    expect(JSON.parse(readFileSync(path.join(dir, 'cursor.json'), 'utf8')).lastPushedSeq).toBe(2);
    cp.failPush = false;
    const second = await link.push();
    expect(second.toSeq).toBe(4);
    expect(cp.lastPushBody!.bundle.entries.map((e) => e.seq)).toEqual([3, 4]);
    // a fresh link resumes from the durable cursor
    const resumed = new HybridLink(config.controlPlane!, { fetchImpl, evidence: proxy.evidence, applyPolicies: proxy.setPolicies, cursorFile: path.join(dir, 'cursor.json'), log: () => {} });
    let rest = await resumed.push();
    expect(rest).toEqual({ pushed: 2, toSeq: 6 });
    while (rest.toSeq < total) rest = await resumed.push();
    expect(rest.toSeq).toBe(total);
    expect(await resumed.push()).toEqual({ pushed: 0, toSeq: total });
  });
});
