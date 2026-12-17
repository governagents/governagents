/**
 * After a restart, the hybrid proxy re-applies the signed bundle
 * it saved even when that bundle expired while it was down, marked stale (status, `/healthz`, a warning line), until
 * the control plane answers with a fresh one. It never swaps to the configuration file's policies when a signed
 * bundle was saved; the file's policies apply only when the saved bundle does not verify, and then it says why.
 * `/policies/reload` stays without sign-in: it only re-compiles the policies in force.
 *
 * No database and no network: the control plane is a fake `fetch`, and every key is generated per run.
 */
import { beforeAll, describe, expect, it } from 'bun:test';
import * as crypto from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { formatOfflineBundleKey, generateAgentKeypair, hybridPolicyHash, keyFingerprint, mintHybridBundle, offlineBundlePublicKey, signedHeaders, type HybridBundleClaims, type HybridBundlePolicy } from '@governagents/agent-identity';
import { loadProxyConfig } from '../src/config';
import { HybridLink } from '../src/hybrid';
import { createProxy } from '../src/server';

const HOUR = 3_600_000;
const SIGNING_PEM = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const SIGNING = offlineBundlePublicKey(SIGNING_PEM, 'stale-test');
const OTHER_PEM = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const OTHER = offlineBundlePublicKey(OTHER_PEM, 'stale-test');
/** The bundle allows every tool call; the configuration file allows `read_*` only. */
const ALLOW_ALL: HybridBundlePolicy = { slug: 'tools', mode: 'enforce', cedar: 'permit(principal, action == SwaYantra::Action::"tool.call", resource);', version: 1, bindingId: 'b1' };

describe('swayantra-proxy: a saved bundle that expired while the proxy was down', () => {
  const kp = generateAgentKeypair();
  const agentId = '00000000-0000-4000-8000-00000000dddd';
  let dir = '';
  let reply: () => Response = () => new Response('down', { status: 503 });
  const fetchImpl = (async () => reply()) as unknown as typeof fetch;
  const claims = (extra: Partial<HybridBundleClaims> = {}): HybridBundleClaims => {
    const policies = extra.policies ?? [ALLOW_ALL];
    const iat = Date.now();
    return { v: 1, typ: 'hybrid', kid: SIGNING.kid, tenant: '00000000-0000-4000-8000-0000000000dd', tenantSlug: 'acme', agent: agentId, agentKey: keyFingerprint(kp.publicKey), seq: 3, iat, exp: iat + 8 * HOUR, hash: hybridPolicyHash(policies), policies, ...extra };
  };
  const json = (body: unknown) => new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });

  /** A fresh process: the proxy built from the configuration file, then the hybrid link started as main.ts does. */
  async function boot(cursor: string, now: () => number, configFile = 'proxy.json') {
    const lines: string[] = [];
    const config = loadProxyConfig(path.join(dir, configFile), {});
    const proxy = createProxy(config, { fetchImpl });
    const link = new HybridLink(config.controlPlane!, { fetchImpl, evidence: proxy.evidence, applyPolicies: proxy.setPolicies, cursorFile: path.join(dir, cursor), log: (l) => lines.push(l), now });
    proxy.attachHybridStatus(() => link.publicStatus());
    await link.start();
    link.stop();
    const check = async (name: string) => {
      const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'policy/check', params: { name, arguments: {} } });
      const res = await proxy.app.request('/mcp', { method: 'POST', headers: { 'content-type': 'application/json', ...signedHeaders({ agentId, method: 'POST', path: '/mcp', body, privateKeyPem: kp.privateKeyPem }) }, body });
      return ((await res.json()) as { result: { outcome: string } }).result.outcome;
    };
    const health = async () => (await (await proxy.app.request('/healthz')).json()) as { policies: Array<{ slug: string }>; hybrid: Record<string, unknown> };
    return { proxy, link, lines, check, health };
  }

  beforeAll(() => {
    dir = mkdtempSync(path.join(tmpdir(), 'sy-hybrid-stale-'));
    writeFileSync(path.join(dir, 'agent.pem'), kp.privateKeyPem);
    const base = {
      agents: [{ id: agentId, slug: 'bot', publicKey: kp.publicKey }],
      policies: [{ slug: 'local-only', cedar: 'permit(principal, action == SwaYantra::Action::"tool.call", resource) when { resource.name like "read_*" };', mode: 'enforce' }],
      upstreams: [{ name: 'github', url: 'http://upstream.invalid/mcp' }],
      controlPlane: { url: 'https://cp.example', tenantSlug: 'acme', agentId, privateKeyFile: './agent.pem', bundlePublicKeys: [formatOfflineBundleKey(SIGNING)] },
    };
    writeFileSync(path.join(dir, 'proxy.json'), JSON.stringify(base));
    // The operator pinned a different bundle key since the bundle was saved.
    writeFileSync(path.join(dir, 'proxy-rotated.json'), JSON.stringify({ ...base, controlPlane: { ...base.controlPlane, bundlePublicKeys: [formatOfflineBundleKey(OTHER)] } }));
  });

  it('re-applies the expired saved bundle, marked stale, instead of the configuration file; a fresh bundle clears it', async () => {
    // First run: the control plane answers; bundle 3 is applied and saved.
    reply = () => json({ bundle: mintHybridBundle(SIGNING_PEM, claims()).token });
    const first = await boot('cursor-a.json', () => Date.now());
    expect(first.link.status).toMatchObject({ bundleSeq: 3, bundleStale: false, policySource: 'signed-bundle' });
    expect(await first.check('github__write_file')).toBe('allowed');

    // Restart nine hours later with the control plane down: the saved bundle has expired.
    reply = () => new Response('down', { status: 503 });
    let now = Date.now() + 9 * HOUR;
    const second = await boot('cursor-a.json', () => now);
    expect(second.link.status).toMatchObject({ bundleSeq: 3, bundleStale: true, policySource: 'signed-bundle', restoreRefusal: null, policies: 1 });
    // The bundle's policies, not the file's: write_file is allowed by the bundle, denied by the file.
    expect(await second.check('github__write_file')).toBe('allowed');
    const health = await second.health();
    expect(health.policies.map((p) => p.slug)).toEqual(['tools']);
    expect(health.hybrid).toMatchObject({ policySource: 'signed-bundle', bundleSeq: 3, bundleStale: true, restoreRefusal: null, failing: true });
    expect(second.lines.some((l) => /WARNING the saved policy bundle 3 expired at .*; its policies stay in force, marked stale/.test(l))).toBe(true);
    // A reload (no sign-in) re-compiles the same set: still the bundle's.
    expect((await second.proxy.app.request('/policies/reload', { method: 'POST' })).status).toBe(200);
    expect(await second.check('github__write_file')).toBe('allowed');

    // The control plane answers again with a fresh bundle: no longer stale.
    reply = () => json({ bundle: mintHybridBundle(SIGNING_PEM, claims({ iat: now, exp: now + 8 * HOUR })).token });
    await second.link.pull();
    expect(second.link.status).toMatchObject({ bundleSeq: 3, bundleStale: false, policySource: 'signed-bundle', lastRefusal: null });

    // A bundle that expires while the proxy runs (the control plane went away): the next tick logs it once and keeps it.
    reply = () => { now += 9 * HOUR; return new Response('down', { status: 503 }); };
    const third = await boot('cursor-a.json', () => now);
    expect(third.link.status).toMatchObject({ bundleSeq: 3, bundleStale: true, policySource: 'signed-bundle' });
    expect(third.lines.filter((l) => /WARNING policy bundle 3 expired at .*; its policies stay in force, marked stale/.test(l))).toHaveLength(1);
    expect(third.lines.some((l) => l.includes('WARNING the saved policy bundle'))).toBe(false);
    expect(await third.check('github__write_file')).toBe('allowed');
  });

  it('a saved bundle that does not verify is not applied: the file\'s policies are in force, and status and the log say why', async () => {
    reply = () => json({ bundle: mintHybridBundle(SIGNING_PEM, claims({ seq: 4 })).token });
    await boot('cursor-b.json', () => Date.now());
    reply = () => new Response('down', { status: 503 });
    const rotated = await boot('cursor-b.json', () => Date.now(), 'proxy-rotated.json');
    expect(rotated.link.status).toMatchObject({ policySource: 'configuration-file', restoreRefusal: 'signature', bundleSeq: null });
    expect(rotated.lines.some((l) => l.includes("WARNING the saved policy bundle does not verify (signature) and is not applied; the configuration file's policies are in force"))).toBe(true);
    expect((await rotated.health()).hybrid).toMatchObject({ policySource: 'configuration-file', restoreRefusal: 'signature' });
    expect(await rotated.check('github__write_file')).toBe('denied');
    expect(await rotated.check('github__read_file')).toBe('allowed');
  });

  it('a damaged state file is reported, not applied', async () => {
    writeFileSync(path.join(dir, 'cursor-c.json.bundle'), JSON.stringify({ seq: 9, hash: null, token: 'syb1.not-a-token.x' }));
    const booted = await boot('cursor-c.json', () => Date.now());
    expect(booted.link.status).toMatchObject({ policySource: 'configuration-file', restoreRefusal: 'malformed' });
    expect(JSON.parse(readFileSync(path.join(dir, 'cursor-c.json.bundle'), 'utf8')).seq).toBe(9);
  });

  it('with no saved bundle and no control plane, the file\'s policies apply and nothing is reported as refused', async () => {
    reply = () => new Response('down', { status: 503 });
    const fresh = await boot('cursor-d.json', () => Date.now());
    expect(fresh.link.status).toMatchObject({ policySource: 'configuration-file', restoreRefusal: null, bundleSeq: null, bundleStale: false });
    expect(fresh.lines.filter((l) => l.includes('WARNING'))).toEqual([]);
  });
});
