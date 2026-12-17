import { randomUUID } from 'node:crypto';

const uuid = (value: unknown): value is string => typeof value === 'string'
  && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);

/** Correlation only: never an enrollment credential, native proof or permission. */
export function activationInstallIds(runtimes: readonly string[], previous: unknown): Record<string, string> {
  const old = previous && typeof previous === 'object' && !Array.isArray(previous) ? previous as Record<string, unknown> : {};
  return Object.fromEntries(runtimes.map((runtime) => [runtime, uuid(old[runtime]) ? old[runtime] : randomUUID()]));
}

/** Browser cookies retain authority for every onboarding mutation. No token appears in this link. */
export function activationHandoffUrl(apiBase: string, tenant: string, runtime: string, agentId: string, installId: string): string {
  const url = new URL(`/t/${encodeURIComponent(tenant)}/admin/onboarding`, new URL(apiBase).origin);
  url.searchParams.set('agentId', agentId);
  url.searchParams.set('runtime', runtime);
  url.searchParams.set('installId', installId);
  return url.toString();
}
