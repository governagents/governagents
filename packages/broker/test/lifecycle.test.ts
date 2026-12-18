/**
 * The provider lifecycle record. Every provider in `CREDENTIAL_PROVIDERS` has an entry with a
 * delivery list and a residual bound; residual windows are never invented (a returned credential without a stated
 * expiry is `unknown`, a returned static secret `until-rotated`, an injected one `none`); a confirmation shortens the
 * window only by a documented propagation bound; revocation outcomes carry fixed strings only; leak fingerprints
 * cover AWS key parts and Postgres URLs. It checks the record only: the OSS export of this package does not include
 * `docs/dev/` (oss/MANIFEST.json), so the docs table is checked by apps/app/test/broker-docs-sync.test.ts.
 */
import { describe, expect, it } from 'bun:test';
import {
  CREDENTIAL_DELIVERIES,
  CREDENTIAL_PROVIDERS,
  PROVIDER_LIFECYCLE,
  cleanupCredential,
  defaultDeliveryFor,
  deliveryAllowed,
  issueFromProvider,
  leakFingerprints,
  lifecycleFor,
  lifecycleTableRow,
  residualAfterConfirmation,
  residualFor,
  residualText,
  sha256Hex,
  TransportRefused,
} from '../src/index';

describe('provider lifecycle record (7.1.3)', () => {
  it('every provider has an entry with deliveries, a default among them, a residual bound and a revocation method', () => {
    expect(Object.keys(PROVIDER_LIFECYCLE).sort()).toEqual([...CREDENTIAL_PROVIDERS].sort());
    for (const provider of CREDENTIAL_PROVIDERS) {
      const entry = lifecycleFor(provider)!;
      expect(entry.provider).toBe(provider);
      expect(entry.deliveries.length).toBeGreaterThan(0);
      for (const d of entry.deliveries) expect(CREDENTIAL_DELIVERIES).toContain(d);
      expect(entry.deliveries).toContain(entry.defaultDelivery);
      expect(['expiry', 'until-rotated', 'until-sessions-terminated', 'until-deleted']).toContain(entry.returnedResidual);
      expect(entry.revocation.method.length).toBeGreaterThan(0);
      expect([true, false, 'tenant-grant']).toContain(entry.revocation.supported);
      // A propagation value only where a revocation call exists; a documented bound only with a propagation value.
      if (entry.revocation.supported === false) expect(entry.revocation.propagation).toBeNull();
      else expect(['not documented', 'about 10 s', 'minutes']).toContain(entry.revocation.propagation!);
      if (entry.revocation.propagationBoundSeconds !== null) expect(entry.revocation.propagation).not.toBeNull();
      expect(lifecycleTableRow(entry)).toHaveLength(7);
    }
    expect(lifecycleFor('unknown-provider')).toBeNull();
  });

  it('Eks is proxied only, offered, and never minted by the broker', async () => {
    expect(PROVIDER_LIFECYCLE.eks).toMatchObject({ deliveries: ['proxied'], defaultDelivery: 'proxied', offered: true });
    expect(PROVIDER_LIFECYCLE.eks.revocation.supported).toBe(false);
    expect(deliveryAllowed('eks', 'proxied')).toEqual({ ok: true });
    for (const d of ['returned', 'inject-only']) expect(deliveryAllowed('eks', d)).toEqual({ ok: false, reason: `provider eks allows delivery proxied, not ${d}` });
    await expect(issueFromProvider({ provider: 'eks', config: {}, secrets: {}, scope: {}, ttlSeconds: 900, subject: 'a' })).rejects.toThrow('minted by the Kubernetes proxy');
    expect(residualFor('eks', { delivery: 'proxied', expiresAt: null })).toEqual({ bound: 'none', until: null });
  });
  it('Postgres supports returned and proxied delivery, with no residual credential on a proxied session', () => {
    expect(deliveryAllowed('postgres-role', 'proxied')).toEqual({ ok: true });
    expect(PROVIDER_LIFECYCLE['postgres-role'].deliveries).toEqual(['returned', 'proxied']);
    expect(residualFor('postgres-role', { delivery: 'proxied', expiresAt: null })).toEqual({ bound: 'none', until: null });
  });

  it('ecr and ghcr are proxied only; registry push is on, its live check pending', () => {
    for (const p of ['ecr', 'ghcr'] as const) {
      const entry = PROVIDER_LIFECYCLE[p];
      expect(entry).toMatchObject({ deliveries: ['proxied'], defaultDelivery: 'proxied', offered: true });
      expect(entry.push).toBe('live-check-pending');
      expect(entry.revocation.supported).toBe(false);
      for (const d of ['returned', 'inject-only']) expect(deliveryAllowed(p, d)).toEqual({ ok: false, reason: `provider ${p} allows delivery proxied, not ${d}` });
      expect(deliveryAllowed(p, 'proxied')).toEqual({ ok: true });
      // A proxied credential never reached the machine.
      expect(residualFor(p, { delivery: 'proxied', expiresAt: null })).toEqual({ bound: 'none', until: null });
    }
  });

  it('The record has an entry for every 7.4 provider-table row', () => {
    // The supported providers: GitHub, AWS (STS, EKS, ECR), Kubernetes, Postgres, Railway, the container registry (GHCR),
    // OAuth and static presets (Vercel, Supabase, Fly).
    for (const p of ['github-app', 'aws-sts', 'eks', 'ecr', 'kubernetes-token', 'postgres-role', 'railway-project-token', 'ghcr', 'oauth-exchange', 'static']) expect(lifecycleFor(p)).not.toBeNull();
  });

  it('states what has landed: GitHub DELETE /installation/token (not documented), Postgres DROP ROLE, the others unsupported', () => {
    expect(PROVIDER_LIFECYCLE['github-app'].revocation).toMatchObject({ method: 'DELETE /installation/token', supported: true, propagation: 'not documented', needsHandle: true });
    expect(PROVIDER_LIFECYCLE['postgres-role'].revocation).toMatchObject({ method: 'NOLOGIN, terminate sessions, DROP OWNED, DROP ROLE', terminatesSessions: true, supported: true, needsHandle: false });
    for (const p of ['oauth-exchange', 'static'] as const) expect(PROVIDER_LIFECYCLE[p].revocation.supported).toBe(false);
    // AWS only where the tenant granted it; Kubernetes deletes the bound Secret.
    expect(PROVIDER_LIFECYCLE['aws-sts'].revocation).toMatchObject({ supported: 'tenant-grant', propagation: 'minutes', propagationBoundSeconds: null });
    expect(PROVIDER_LIFECYCLE['kubernetes-token'].revocation).toMatchObject({ supported: true, propagation: 'about 10 s', propagationBoundSeconds: null });
    expect(lifecycleTableRow(PROVIDER_LIFECYCLE['aws-sts'])[5]).toBe('where the tenant granted it');
    // Long-lived secrets default to inject-only; client-credentials OAuth too.
    expect(defaultDeliveryFor('static')).toBe('inject-only');
    expect(defaultDeliveryFor('oauth-exchange', { grant: 'client-credentials' })).toBe('inject-only');
    expect(defaultDeliveryFor('oauth-exchange', { grant: 'token-exchange' })).toBe('returned');
    expect(defaultDeliveryFor('github-app')).toBe('returned');
    expect(deliveryAllowed('static', 'returned')).toEqual({ ok: true });
    expect(deliveryAllowed('aws-sts', 'inject-only').ok).toBe(false);
    expect(deliveryAllowed('aws-sts', 'proxied')).toEqual({ ok: true });
    expect(residualFor('aws-sts', { delivery: 'proxied', expiresAt: null })).toEqual({ bound: 'none', until: null });
    expect(deliveryAllowed('github-app', 'proxied').ok).toBe(true);
    expect(residualFor('github-app', { delivery: 'proxied', expiresAt: null })).toEqual({ bound: 'none', until: null });
    expect(deliveryAllowed('ecr', 'proxied').ok).toBe(true);
  });

  it('7.4.4: a Railway project token is returned per lease, deleted by projectTokenDelete, its residual until deleted with no provider expiry', () => {
    const entry = PROVIDER_LIFECYCLE['railway-project-token'];
    expect(entry).toMatchObject({ deliveries: ['returned'], defaultDelivery: 'returned', offered: true, returnedResidual: 'until-deleted' });
    expect(entry.revocation).toMatchObject({ method: 'projectTokenDelete', supported: true, propagation: 'not documented', propagationBoundSeconds: null, needsHandle: false, afterInjection: true });
    expect(entry.transport).toContain('RAILWAY_TOKEN');
    expect(deliveryAllowed('railway-project-token', 'inject-only').ok).toBe(false);
    const returned = residualFor('railway-project-token', { delivery: 'returned', expiresAt: null });
    expect(returned).toEqual({ bound: 'until-deleted', until: null });
    expect(residualText(returned, 'railway-project-token')).toBe('until the project token is deleted; no provider expiry');
    expect(residualText(returned)).toBe('until it is deleted at the provider');
    // Injected into one egress request: it never reached the machine (the token is still deleted, afterInjection).
    expect(residualFor('railway-project-token', { delivery: 'inject-only', expiresAt: null })).toEqual({ bound: 'none', until: null });
    expect(lifecycleTableRow(entry)[3]).toBe('until the project token is deleted; no provider expiry');
    // PaaS presets are static, inject-only sources: residual none, no revocation call.
    expect(residualFor('static', { delivery: 'inject-only', expiresAt: null })).toEqual({ bound: 'none', until: null });
    for (const p of CREDENTIAL_PROVIDERS) if (p !== 'railway-project-token') expect(PROVIDER_LIFECYCLE[p].revocation.afterInjection ?? false).toBe(false);
  });

  it('residual windows: none when injected, the stated expiry when returned, unknown or until-rotated where no date exists', () => {
    const at = new Date('2030-01-01T01:00:00Z');
    expect(residualFor('github-app', { delivery: 'injected', expiresAt: at })).toEqual({ bound: 'none', until: null });
    expect(residualFor('oauth-exchange', { delivery: 'injected', expiresAt: null })).toEqual({ bound: 'none', until: null });
    expect(residualFor('github-app', { delivery: 'returned', expiresAt: at })).toEqual({ bound: 'until', until: at });
    expect(residualFor('oauth-exchange', { delivery: 'returned', expiresAt: null })).toEqual({ bound: 'unknown', until: null });
    expect(residualFor('static', { delivery: 'returned', expiresAt: null })).toEqual({ bound: 'until-rotated', until: null });
    // No record yet: the stated expiry, or unknown.
    expect(residualFor('eks', { delivery: 'returned', expiresAt: null })).toEqual({ bound: 'unknown', until: null });
    expect(residualText({ bound: 'unknown', until: null })).toBe("unknown: the provider did not state this token's lifetime");
    expect(residualText({ bound: 'until-rotated', until: null })).toBe('until rotated at the source');
    // Postgres revocation terminates each open session before the drop; the stored kind is session-bound.
    expect(residualFor('postgres-role', { delivery: 'returned', expiresAt: at })).toEqual({ bound: 'until-sessions-terminated', until: null });
    expect(residualText({ bound: 'until-sessions-terminated', until: null }, 'postgres-role')).toBe('until each open session is terminated');
    expect(residualText({ bound: 'until-sessions-terminated', until: null })).toBe('until each open session is terminated');
    expect(lifecycleTableRow(PROVIDER_LIFECYCLE['postgres-role'])[3]).toBe('until each open session is terminated');
    // A confirmation does not end the window without a documented bound (GitHub: not documented; runs to expiry).
    expect(residualAfterConfirmation('github-app', { bound: 'until', until: at }, new Date('2030-01-01T00:10:00Z'))).toEqual({ bound: 'until', until: at });
  });

  it('cleanupCredential: not_supported for a provider without a revocation call; fixed strings only on failure', async () => {
    expect(await cleanupCredential({ provider: 'aws-sts', cleanup: null }, {})).toEqual({ status: 'not_supported', detail: 'no tenant grant: the session expires' });
    expect(await cleanupCredential({ provider: 'static', cleanup: null }, {})).toMatchObject({ status: 'not_supported' });
    expect(await cleanupCredential({ provider: 'ecr', cleanup: null }, {})).toMatchObject({ status: 'not_supported' });
    const refused = (async () => { throw new TransportRefused('redirect-cross-origin'); }) as never;
    expect(await cleanupCredential({ provider: 'github-app', cleanup: { revoke: 'github-installation-token' }, secret: 'ghs_x' }, {}, { fetchImpl: refused })).toEqual({ status: 'failed', detail: 'refused: redirect-cross-origin' });
    const throwing = (async () => { throw new Error('ECONNREFUSED 10.0.0.1:443 SECRET-MARKER'); }) as never;
    expect(await cleanupCredential({ provider: 'github-app', cleanup: null, secret: 'ghs_x' }, {}, { fetchImpl: throwing })).toEqual({ status: 'failed', detail: 'request failed' });
    // GitHub Enterprise Server: the API the token came from.
    const urls: string[] = [];
    const ghes = (async (url: string) => { urls.push(url); return new Response(null, { status: 204 }); }) as never;
    expect(await cleanupCredential({ provider: 'github-app', cleanup: { apiBase: 'https://ghe.example/api/v3' }, secret: 'ghs_x' }, {}, { fetchImpl: ghes })).toEqual({ status: 'confirmed', detail: 'HTTP 204' });
    expect(urls).toEqual(['https://ghe.example/api/v3/installation/token']);
    // Postgres: a drop that throws is failed without the database's message.
    const execSql = async () => { throw new Error('role "sy_x" cannot be dropped SECRET-MARKER'); };
    expect(await cleanupCredential({ provider: 'postgres-role', cleanup: { role: 'sy_abc' } }, { adminUrl: 'postgres://a:b@db.example/x' }, { execSql })).toEqual({ status: 'failed', detail: 'role lookup failed' });
    const ran: string[] = [];
    expect(await cleanupCredential({ provider: 'postgres-role', cleanup: { role: 'sy_abc' } }, { adminUrl: 'postgres://a:b@db.example/x' }, { execSql: async (_u, s) => { ran.push(s); return s.includes('count(*)') ? [{ n: 0 }] : s.includes('pg_roles') ? [{ present: 1 }] : []; } })).toEqual({ status: 'confirmed', detail: 'role dropped' });
    expect(ran.at(-1)).toBe('DROP ROLE IF EXISTS "sy_abc"');
    expect(ran.slice(1, 3)).toEqual(['ALTER ROLE "sy_abc" NOLOGIN', expect.stringContaining('pg_terminate_backend')]);
  });

  it('leak fingerprints: each AWS key part and the Postgres URL and password are hinted and hashed', () => {
    const aws = JSON.stringify({ accessKeyId: 'ASIAEXAMPLESESSION01', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', sessionToken: 'IQoJb3JpZ2luX2VjEXAMPLETOKEN', expiration: '2030-01-01T00:00:00Z' });
    const fp = leakFingerprints('aws-sts', aws);
    expect(fp.map((f) => f.part)).toEqual(['aws.accessKeyId', 'aws.secretAccessKey', 'aws.sessionToken']);
    expect(fp[1]).toEqual({ part: 'aws.secretAccessKey', hint: 'wJalrXUtnFEM', hash: sha256Hex('wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY') });
    const url = 'postgres://sy_0123456789ab:pw_abcdefghijklmnopqrstuvwxyz012345@db.example:5432/app';
    const pg = leakFingerprints('postgres-role', url);
    expect(pg.map((f) => f.part)).toEqual(['postgres.url', 'postgres.password']);
    expect(pg[0]!.hint.startsWith('postgres://sy_')).toBe(true);
    expect(pg[0]!.hash).toBe(sha256Hex(url));
    expect(pg[1]).toMatchObject({ hint: 'pw_abcdefghi', hash: sha256Hex('pw_abcdefghijklmnopqrstuvwxyz012345') });
    // Assembled at run time so the repository holds no token-shaped literal.
    expect(leakFingerprints('github-app', ['ghs', 'abcdefghijklmnopqrstuvwxyz0123'].join('_'))).toEqual([]);
    expect(leakFingerprints('aws-sts', 'not json')).toEqual([]);
  });
});
