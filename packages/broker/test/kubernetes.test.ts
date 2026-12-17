/**
 * Kubernetes TokenRequest against a stub API server. The request shape follows the
 * `authentication.k8s.io/v1` TokenRequest reference (spec.audiences, spec.expirationSeconds; status.token,
 * status.expirationTimestamp), the expiry floor is 600 seconds, the stated expiry is the API server's (never the one
 * requested), and a source CA is the only trust anchor: a local TLS server with a certificate generated at test time
 * (no key is committed) is reached with that CA and refused without it.
 */
import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { cleanupCredential, intersectScope, issueFromProvider, KUBERNETES_LEASE_LABEL, kubernetesLeaseSecretName, KUBERNETES_TOKEN_MIN_SECONDS, kubernetesExpirationSeconds, kubernetesTokenRequest, kubernetesTokenRequestUrl, lifecycleFor, ProviderError, residualFor, ScopeRefused, type FetchLike } from '../src/index';

interface Seen { url: string; method: string; headers: Record<string, string>; body: unknown }

function stub(answer: { status?: number; body?: unknown } = {}): { fetchImpl: FetchLike; seen: Seen[] } {
  const seen: Seen[] = [];
  const fetchImpl: FetchLike = async (url, init) => {
    seen.push({ url, method: init?.method ?? 'GET', headers: Object.fromEntries(new Headers(init?.headers).entries()), body: init?.body ? JSON.parse(String(init.body)) : null });
    const body = answer.body ?? { apiVersion: 'authentication.k8s.io/v1', kind: 'TokenRequest', spec: {}, status: { token: 'eyJhbGciOiJSUzI1NiJ9.k8s-token', expirationTimestamp: '2030-01-01T00:17:00Z' } };
    return new Response(JSON.stringify(body), { status: answer.status ?? 201, headers: { 'content-type': 'application/json' } });
  };
  return { fetchImpl, seen };
}

const base = { server: 'https://k8s.example:6443/', bearer: 'operator-sa-token', namespace: 'agents', serviceAccount: 'deployer' };

describe('kubernetesTokenRequest (7.4.3)', () => {
  it('posts a TokenRequest to the service account token subresource with the operator bearer', async () => {
    const { fetchImpl, seen } = stub();
    const cred = await kubernetesTokenRequest({ ...base, audiences: ['https://kubernetes.default.svc'], expirationSeconds: 900, fetchImpl });
    expect(seen).toHaveLength(1);
    expect(seen[0]!.url).toBe('https://k8s.example:6443/api/v1/namespaces/agents/serviceaccounts/deployer/token');
    expect(seen[0]!.method).toBe('POST');
    expect(seen[0]!.headers.authorization).toBe('Bearer operator-sa-token');
    expect(seen[0]!.headers['content-type']).toBe('application/json');
    expect(seen[0]!.body).toEqual({ apiVersion: 'authentication.k8s.io/v1', kind: 'TokenRequest', spec: { expirationSeconds: 900, audiences: ['https://kubernetes.default.svc'] } });
    expect(cred.provider).toBe('kubernetes-token');
    expect(cred.secret).toBe('eyJhbGciOiJSUzI1NiJ9.k8s-token');
    // The stated expiry, not the requested one.
    expect(cred.expiresAt?.toISOString()).toBe('2030-01-01T00:17:00.000Z');
    expect(cred.inject).toEqual({ header: 'authorization', value: 'Bearer eyJhbGciOiJSUzI1NiJ9.k8s-token' });
    expect(cred.cleanup).toBeNull();
    expect(cred.scope).toMatchObject({ namespace: 'agents', serviceAccount: 'deployer' });
  });

  it('omits spec.audiences when none are set, and raises a short lifetime to the 600-second floor', async () => {
    const { fetchImpl, seen } = stub();
    await kubernetesTokenRequest({ ...base, expirationSeconds: 60, fetchImpl });
    expect(seen[0]!.body).toEqual({ apiVersion: 'authentication.k8s.io/v1', kind: 'TokenRequest', spec: { expirationSeconds: KUBERNETES_TOKEN_MIN_SECONDS } });
    expect(KUBERNETES_TOKEN_MIN_SECONDS).toBe(600);
    expect(kubernetesExpirationSeconds(0)).toBe(600);
    expect(kubernetesExpirationSeconds(Number.NaN)).toBe(600);
    expect(kubernetesExpirationSeconds(3600.7)).toBe(3600);
  });

  it('records no expiry when the API server stated none, and refuses an answer without a token with the status only', async () => {
    const noExpiry = stub({ body: { status: { token: 'tok' } } });
    expect((await kubernetesTokenRequest({ ...base, expirationSeconds: 600, fetchImpl: noExpiry.fetchImpl })).expiresAt).toBeNull();
    const forbidden = stub({ status: 403, body: { kind: 'Status', message: 'serviceaccounts "deployer" is forbidden: SECRET-MARKER' } });
    const err = await kubernetesTokenRequest({ ...base, expirationSeconds: 600, fetchImpl: forbidden.fetchImpl }).catch((e) => e);
    expect(err).toBeInstanceOf(ProviderError);
    expect((err as ProviderError).status).toBe(403);
    expect(String((err as Error).message)).not.toContain('SECRET-MARKER');
    const empty = stub({ status: 201, body: { status: {} } });
    expect(String((await kubernetesTokenRequest({ ...base, expirationSeconds: 600, fetchImpl: empty.fetchImpl }).catch((e) => e)).message)).toContain('no token');
  });

  it('refuses plain http and invalid names before any request', async () => {
    const { fetchImpl, seen } = stub();
    for (const bad of [{ server: 'http://k8s.example' }, { namespace: 'Agents' }, { namespace: 'a/../b' }, { serviceAccount: 'x/token' }]) {
      await expect(kubernetesTokenRequest({ ...base, ...bad, expirationSeconds: 600, fetchImpl })).rejects.toBeInstanceOf(ProviderError);
    }
    expect(seen).toHaveLength(0);
    expect(kubernetesTokenRequestUrl('https://k/', 'ns', 'a.b')).toBe('https://k/api/v1/namespaces/ns/serviceaccounts/a.b/token');
  });

  it('hands a pinned CA to the CA-aware fetch, never to the plain one, and refuses a pinned CA with no such fetch', async () => {
    const plain = stub();
    const pinned = stub();
    const cas: string[] = [];
    await kubernetesTokenRequest({ ...base, caPem: 'CA-PEM', expirationSeconds: 600, fetchImpl: plain.fetchImpl, fetchWithCa: (ca) => { cas.push(ca); return pinned.fetchImpl; } });
    expect(cas).toEqual(['CA-PEM']);
    expect(pinned.seen).toHaveLength(1);
    expect(plain.seen).toHaveLength(0);
    await expect(kubernetesTokenRequest({ ...base, caPem: 'CA-PEM', expirationSeconds: 600, fetchImpl: plain.fetchImpl })).rejects.toThrow('no CA-aware transport');
    expect(plain.seen).toHaveLength(0);
  });
});

describe('the kubernetes-token provider (7.4.3)', () => {
  it('dispatches from a source: config server/namespace/serviceAccount/audiences, secrets bearer/caPem, the requested lifetime', async () => {
    const { fetchImpl, seen } = stub();
    const cred = await issueFromProvider({ provider: 'kubernetes-token', config: { server: 'https://k8s.example', namespace: 'agents', serviceAccount: 'deployer', audiences: ['a', 'b'] }, secrets: { bearer: 'op' }, scope: { audiences: ['b'] }, ttlSeconds: 1200, subject: 'agent-1' }, { fetchImpl });
    expect(cred.provider).toBe('kubernetes-token');
    expect(seen[0]!.body).toEqual({ apiVersion: 'authentication.k8s.io/v1', kind: 'TokenRequest', spec: { expirationSeconds: 1200, audiences: ['b'] } });
    await expect(issueFromProvider({ provider: 'kubernetes-token', config: { server: 'https://k8s.example', namespace: 'agents', serviceAccount: 'deployer' }, secrets: {}, scope: {}, ttlSeconds: 600, subject: 'a' }, { fetchImpl })).rejects.toThrow('bearer is required');
  });

  it('scope: only the source audiences narrow; namespace and service account are fixed', () => {
    expect(intersectScope('kubernetes-token', { audiences: ['a', 'b'] }, {})).toEqual({ audiences: ['a', 'b'] });
    expect(intersectScope('kubernetes-token', { audiences: ['a', 'b'] }, { audiences: ['a'] })).toEqual({ audiences: ['a'] });
    expect(intersectScope('kubernetes-token', {}, {})).toEqual({});
    expect(() => intersectScope('kubernetes-token', { audiences: ['a'] }, { audiences: ['c'] })).toThrow(ScopeRefused);
    expect(() => intersectScope('kubernetes-token', {}, { audiences: ['c'] })).toThrow(ScopeRefused);
    expect(() => intersectScope('kubernetes-token', {}, { namespace: 'kube-system' })).toThrow(ScopeRefused);
    expect(() => intersectScope('kubernetes-token', {}, { serviceAccount: 'admin' })).toThrow(ScopeRefused);
    expect(() => intersectScope('kubernetes-token', {}, { verbs: ['*'] })).toThrow(ScopeRefused);
  });

  it('lifecycle: returned or proxied, residual the stated token lifetime; revokes by deleting the bound Secret, about 10 s', () => {
    const entry = lifecycleFor('kubernetes-token')!;
    expect(entry.deliveries).toEqual(['returned', 'proxied']);
    expect(entry.offered).toBe(true);
    expect(entry.revocation).toMatchObject({ method: 'delete the bound Secret', supported: true, propagation: 'about 10 s', propagationBoundSeconds: null });
    const at = new Date('2030-01-01T00:10:00Z');
    expect(residualFor('kubernetes-token', { delivery: 'returned', expiresAt: at })).toEqual({ bound: 'until', until: at });
  });
});

const OPENSSL = Bun.which('openssl');

describe('CA pinning against a local TLS API server (7.4.3)', () => {
  if (!OPENSSL) {
    it.skip('needs openssl to generate a throwaway certificate', () => {});
    return;
  }
  let dir = '';
  let ca = '';
  let server: ReturnType<typeof Bun.serve> | null = null;
  const bodies: unknown[] = [];

  beforeAll(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'k8s-ca-'));
    const keyPath = path.join(dir, 'key.pem');
    const certPath = path.join(dir, 'cert.pem');
    const r = spawnSync(OPENSSL!, ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', keyPath, '-out', certPath, '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost']);
    if (r.status !== 0) throw new Error(`openssl failed: ${r.stderr}`);
    ca = fs.readFileSync(certPath, 'utf8');
    server = Bun.serve({
      port: 0,
      hostname: '127.0.0.1',
      tls: { cert: fs.readFileSync(certPath, 'utf8'), key: fs.readFileSync(keyPath, 'utf8') },
      async fetch(req) {
        bodies.push({ path: new URL(req.url).pathname, auth: req.headers.get('authorization'), body: await req.json() });
        return Response.json({ apiVersion: 'authentication.k8s.io/v1', kind: 'TokenRequest', status: { token: 'pinned-token', expirationTimestamp: '2030-01-01T00:10:00Z' } }, { status: 201 });
      },
    });
  });

  afterAll(() => {
    server?.stop(true);
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  });

  // Bun's fetch takes a per-request trust anchor (`tls.ca`); production builds the same on 0.9's pinned transport.
  const withCa = (caPem: string): FetchLike => (url, init) => fetch(url, { ...init, tls: { ca: caPem } } as RequestInit);

  it('trusts the source CA and reaches the API server', async () => {
    const cred = await kubernetesTokenRequest({ ...base, server: `https://localhost:${server!.port}`, caPem: ca, expirationSeconds: 600, fetchWithCa: withCa });
    expect(cred.secret).toBe('pinned-token');
    expect(bodies.at(-1)).toEqual({ path: '/api/v1/namespaces/agents/serviceaccounts/deployer/token', auth: 'Bearer operator-sa-token', body: { apiVersion: 'authentication.k8s.io/v1', kind: 'TokenRequest', spec: { expirationSeconds: 600 } } });
  });

  it('refuses the self-signed API server without the CA, and with the CA under a name the certificate does not carry', async () => {
    const before = bodies.length;
    await expect(kubernetesTokenRequest({ ...base, server: `https://localhost:${server!.port}`, expirationSeconds: 600 })).rejects.toThrow();
    await expect(kubernetesTokenRequest({ ...base, server: `https://127.0.0.1:${server!.port}`, caPem: ca, expirationSeconds: 600, fetchWithCa: withCa })).rejects.toThrow();
    expect(bodies.length).toBe(before);
  });
});

describe('Kubernetes bound Secrets', () => {
  const lease = '7d5e1c9a-0000-4000-8000-0000000000aa';
  const name = kubernetesLeaseSecretName(lease);
  const uid = '0b9a3f4e-1111-4222-8333-444455556666';

  /** A stub API server: Secrets create (201 with a uid) and delete (`deleteStatus`), TokenRequest (`tokenStatus`). */
  function apiServer(o: { tokenStatus?: number; deleteStatus?: number; createStatus?: number } = {}) {
    const seen: Seen[] = [];
    const fetchImpl: FetchLike = async (url, init) => {
      const method = init?.method ?? 'GET';
      seen.push({ url, method, headers: Object.fromEntries(new Headers(init?.headers).entries()), body: init?.body ? JSON.parse(String(init.body)) : null });
      if (url.endsWith('/secrets') && method === 'POST') {
        const body = JSON.parse(String(init!.body)) as { metadata: Record<string, unknown> };
        return Response.json({ apiVersion: 'v1', kind: 'Secret', metadata: { ...body.metadata, namespace: 'agents', uid } }, { status: o.createStatus ?? 201 });
      }
      if (url.includes('/secrets/') && method === 'DELETE') return Response.json({ kind: 'Status', status: o.deleteStatus === 200 || o.deleteStatus === undefined ? 'Success' : 'Failure' }, { status: o.deleteStatus ?? 200 });
      if (url.endsWith('/token')) return Response.json(o.tokenStatus && o.tokenStatus >= 400 ? { kind: 'Status', message: 'K8S-ERROR-MARKER' } : { status: { token: 'bound-token-example', expirationTimestamp: '2030-01-01T00:10:00Z' } }, { status: o.tokenStatus ?? 201 });
      return new Response('not found', { status: 404 });
    };
    return { fetchImpl, seen };
  }

  it('creates the per-lease Secret before the TokenRequest and binds the token to it (name and uid)', async () => {
    const { fetchImpl, seen } = apiServer();
    const cred = await kubernetesTokenRequest({ ...base, expirationSeconds: 600, leaseId: lease, fetchImpl });
    expect(seen.map((s) => `${s.method} ${s.url}`)).toEqual([
      'POST https://k8s.example:6443/api/v1/namespaces/agents/secrets',
      'POST https://k8s.example:6443/api/v1/namespaces/agents/serviceaccounts/deployer/token',
    ]);
    expect(seen[0]!.body).toEqual({ apiVersion: 'v1', kind: 'Secret', metadata: { name, labels: { [KUBERNETES_LEASE_LABEL]: lease } }, type: 'Opaque' });
    expect(name).toBe(`swayantra-lease-${lease}`);
    expect(KUBERNETES_LEASE_LABEL).toBe('swayantra.dev/lease');
    expect((seen[1]!.body as { spec: Record<string, unknown> }).spec.boundObjectRef).toEqual({ kind: 'Secret', apiVersion: 'v1', name, uid });
    expect(cred.cleanup).toEqual({ server: base.server, namespace: 'agents', secretName: name, secretUid: uid });
  });

  it('a Secret create failure stops before any token; a refused TokenRequest deletes the Secret again', async () => {
    const noSecret = apiServer({ createStatus: 403 });
    await expect(kubernetesTokenRequest({ ...base, expirationSeconds: 600, leaseId: lease, fetchImpl: noSecret.fetchImpl })).rejects.toThrow('Kubernetes Secret create failed (HTTP 403)');
    expect(noSecret.seen).toHaveLength(1);
    const refused = apiServer({ tokenStatus: 403 });
    const err = await kubernetesTokenRequest({ ...base, expirationSeconds: 600, leaseId: lease, fetchImpl: refused.fetchImpl }).catch((e) => e);
    expect(err).toBeInstanceOf(ProviderError);
    expect(String(err.message)).not.toContain('K8S-ERROR-MARKER');
    expect(refused.seen.map((s) => s.method)).toEqual(['POST', 'POST', 'DELETE']);
    expect(refused.seen[2]!.body).toEqual({ apiVersion: 'v1', kind: 'DeleteOptions', preconditions: { uid } });
  });

  it('refuses a lease id that cannot name a Secret', async () => {
    await expect(kubernetesTokenRequest({ ...base, expirationSeconds: 600, leaseId: 'Not_A_Name', fetchImpl: apiServer().fetchImpl })).rejects.toThrow(/lease id/);
  });

  it('a source mint binds to the lease; release deletes the Secret (uid precondition) and is confirmed', async () => {
    const { fetchImpl, seen } = apiServer();
    const source = { config: { server: 'https://k8s.example', namespace: 'agents', serviceAccount: 'deployer' }, secrets: { bearer: 'op' } };
    const cred = await issueFromProvider({ provider: 'kubernetes-token', ...source, scope: {}, ttlSeconds: 600, subject: 'a', leaseId: lease }, { fetchImpl });
    const out = await cleanupCredential({ provider: 'kubernetes-token', cleanup: cred.cleanup, config: source.config }, source.secrets, { fetchImpl });
    expect(out).toEqual({ status: 'confirmed', detail: 'bound Secret deleted' });
    const del = seen.at(-1)!;
    expect(`${del.method} ${del.url}`).toBe(`DELETE https://k8s.example/api/v1/namespaces/agents/secrets/${name}`);
    expect(del.body).toEqual({ apiVersion: 'v1', kind: 'DeleteOptions', preconditions: { uid } });
    expect(del.headers.authorization).toBe('Bearer op');
  });

  it('a Secret already gone is confirmed; a failed delete is failed and the residual stays the token lifetime', async () => {
    const cleanup = { server: 'https://k8s.example', namespace: 'agents', secretName: name, secretUid: uid };
    expect(await cleanupCredential({ provider: 'kubernetes-token', cleanup }, { bearer: 'op' }, { fetchImpl: apiServer({ deleteStatus: 404 }).fetchImpl })).toEqual({ status: 'confirmed', detail: 'bound Secret already gone' });
    expect(await cleanupCredential({ provider: 'kubernetes-token', cleanup }, { bearer: 'op' }, { fetchImpl: apiServer({ deleteStatus: 403 }).fetchImpl })).toEqual({ status: 'failed', detail: 'HTTP 403' });
    expect(await cleanupCredential({ provider: 'kubernetes-token', cleanup }, { bearer: 'op' }, { fetchImpl: async () => { throw new Error('ECONNREFUSED'); } })).toEqual({ status: 'failed', detail: 'request failed' });
    const at = new Date('2030-01-01T00:10:00Z');
    expect(residualFor('kubernetes-token', { delivery: 'returned', expiresAt: at })).toEqual({ bound: 'until', until: at });
    expect(await cleanupCredential({ provider: 'kubernetes-token', cleanup: null }, { bearer: 'op' })).toEqual({ status: 'failed', detail: 'no bound Secret recorded' });
    expect(await cleanupCredential({ provider: 'kubernetes-token', cleanup }, {})).toEqual({ status: 'failed', detail: 'no cluster credential' });
  });

  it('a pinned CA goes to the CA-aware transport for the delete too', async () => {
    const { fetchImpl, seen } = apiServer();
    const pinned: string[] = [];
    const out = await cleanupCredential({ provider: 'kubernetes-token', cleanup: { server: 'https://k8s.example', namespace: 'agents', secretName: name, secretUid: uid } }, { bearer: 'op', caPem: 'PEM' }, { fetchImpl: async () => { throw new Error('plain fetch used'); }, fetchWithCa: (ca) => { pinned.push(ca); return fetchImpl; } });
    expect(out.status).toBe('confirmed');
    expect(pinned).toEqual(['PEM']);
    expect(seen).toHaveLength(1);
  });
});
