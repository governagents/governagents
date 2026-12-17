import { describe, expect, it } from 'bun:test';
import { noRefreshLock } from '../src/api/client';
import type { CredentialStore, StoredCliLogin } from '../src/credentials/store';
import type { HookConfig } from '../src/hook/config';
import { sendKeyReports, type KeyFinding } from '../src/scan/standing-keys';
import type { ScanTarget } from '../src/scan/send';

// The standing-key reports `governagents scan` sends, by scope, with the control plane
// stubbed. Pure: no network, no file system.

const ORIGIN = 'https://app.example.test';
const AGENT = 'agt-11111111-1111-4111-8111-111111111111';
const MACHINE = 'mch-22222222-2222-4222-8222-222222222222';

function target(over: Partial<HookConfig> = {}): Extract<ScanTarget, { state: 'ready' }> {
  const login: StoredCliLogin = {
    version: 1, accessToken: 'swyc_test_access_not_real', refreshToken: 'swyc_test_refresh_not_real',
    accessExpiresAt: new Date(Date.now() + 3_600_000).toISOString(), tenant: { slug: 'acme', name: 'Acme' },
    user: { email: 'dev@example.test' }, apiBase: ORIGIN, savedAt: new Date().toISOString(),
  };
  const store: CredentialStore = { backend: 'file', isolation: 'none', read: async () => login, write: async () => {}, delete: async () => true };
  const config = { source: 'user', path: '/home/dev/.governagents/config.json', origin: ORIGIN, tenant: 'acme', agentId: AGENT, keyPath: '/home/dev/.governagents/keys/a.pem', pinnedHost: 'app.example.test', bundlePublicKeys: [], caFile: null, osUser: 'dev', ...over } as HookConfig;
  return { state: 'ready', workspace: 'acme', store, login, config };
}

const finding = (i: number): KeyFinding => ({ fingerprint: `fp-${i}`, kid: 'dfk1-test', detector: 'secret.aws-access-key', confidence: 'high', origin: 'file', location: `~/.aws/credentials#${i}` } as KeyFinding);

interface Sent { method: string; path: string; body: Record<string, unknown> | null }

/** `GET /cli/me` names `agents`; the reports route answers each call in turn with `answers`. */
function controlPlane(opts: { agents?: Array<{ id: string; machine: { id: string; hostname: string | null } | null }>; meStatus?: number; answers?: Array<{ status: number; body: unknown } | 'throw'> } = {}) {
  const sent: Sent[] = [];
  const answers = [...(opts.answers ?? [])];
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const method = init?.method ?? 'GET';
    sent.push({ method, path: url.pathname, body: typeof init?.body === 'string' ? JSON.parse(init.body) as Record<string, unknown> : null });
    if (method === 'GET' && url.pathname.endsWith('/cli/me')) {
      if (opts.meStatus && opts.meStatus !== 200) return json(opts.meStatus, { error: 'internal' });
      const agents = opts.agents ?? [{ id: AGENT, machine: { id: MACHINE, hostname: 'devbox' } }];
      return json(200, { user: { id: 'usr-1', email: 'dev@example.test' }, tenant: { slug: 'acme', name: 'Acme' }, apiBase: ORIGIN, mfaEnrolled: true, login: { id: 'cli-1' },
        agents: agents.map((a) => ({ id: a.id, slug: `${a.id}-slug`, runtime: 'claude-code', status: 'active', installSource: 'cli', machine: a.machine, lastHeartbeatAt: null, lastSeenAt: null })) });
    }
    if (method === 'POST' && url.pathname.endsWith('/cli/standing-keys/reports')) {
      const next = answers.shift() ?? { status: 200, body: { accepted: true, report: { newKeys: 0, findings: 0 } } };
      if (next === 'throw') throw new Error('socket hang up');
      return json(next.status, next.body);
    }
    return json(404, { error: 'not-found' });
  }) as typeof fetch;
  return { sent, fetchImpl };
}

const reportBodies = (sent: Sent[]) => sent.filter((s) => s.method === 'POST').map((s) => s.body!);

describe('sendKeyReports: the standing-key reports a scan sends (safe data)', () => {
  it('sends the machine, project and repo reports to this machine\'s record and reads each answer', async () => {
    const cp = controlPlane({ answers: [
      { status: 200, body: { accepted: true, report: { newKeys: 2, findings: 3 } } },
      { status: 200, body: { accepted: true, completeIgnored: 'a scan of part of the project cannot mark keys gone', report: { newKeys: 0, findings: 1 } } },
      { status: 200, body: { accepted: true, report: {} } },
    ] });
    const out = await sendKeyReports(target(), {
      machine: { complete: true, findings: [finding(1), finding(2), finding(3)] },
      project: { key: 'proj-1', complete: false, findings: [finding(4)] },
      repo: { ref: 'github.com/acme/app', commit: 'a'.repeat(40), complete: true, defaultBranch: true, findings: [] },
    }, { fetchImpl: cp.fetchImpl, lock: noRefreshLock });
    expect(out).toEqual([
      { scope: 'machine', state: 'sent', newKeys: 2, findings: 3 },
      { scope: 'project', state: 'sent', newKeys: 0, findings: 1, partial: 'a scan of part of the project cannot mark keys gone' },
      { scope: 'repo', state: 'sent', newKeys: 0, findings: 0 },
    ]);
    const bodies = reportBodies(cp.sent);
    expect(bodies[0]).toMatchObject({ scope: { kind: 'machine', machineId: MACHINE }, complete: true });
    expect(bodies[1]).toMatchObject({ scope: { kind: 'machine', machineId: MACHINE, project: 'proj-1' }, complete: false });
    expect(bodies[2]).toMatchObject({ scope: { kind: 'repo', ref: 'github.com/acme/app', commit: 'a'.repeat(40), defaultBranch: true }, complete: true, findings: [] });
    expect(cp.sent.filter((s) => s.method === 'GET').map((s) => s.path)).toEqual(['/t/acme/api/v1/cli/me']);
    expect(cp.sent.filter((s) => s.method === 'POST').every((s) => s.path === '/t/acme/api/v1/cli/standing-keys/reports')).toBe(true);
  });

  it('records a refusal with or without a reason, and a request that fails or throws as not sent', async () => {
    const cp = controlPlane({ answers: [
      { status: 200, body: { accepted: false, reason: 'scan-too-large' } },
      { status: 200, body: { accepted: false } },
      { status: 500, body: { error: 'internal' } },
      'throw',
    ] });
    const t = target({ runtimeAgents: { codex: { agentId: AGENT, keyPath: '/k.pem' } } as HookConfig['runtimeAgents'] });
    const machine = { complete: true, findings: [finding(1)] };
    const first = await sendKeyReports(t, { machine, project: { key: 'p', complete: true, findings: [] }, repo: null }, { fetchImpl: cp.fetchImpl, lock: noRefreshLock });
    expect(first).toEqual([{ scope: 'machine', state: 'refused', reason: 'scan-too-large' }, { scope: 'project', state: 'refused', reason: 'not accepted' }]);
    const second = await sendKeyReports(t, { machine, repo: { ref: 'github.com/acme/app', commit: 'b'.repeat(40), complete: true, defaultBranch: false, findings: [] } }, { fetchImpl: cp.fetchImpl, lock: noRefreshLock });
    expect(second.map((r) => [r.scope, r.state])).toEqual([['machine', 'not-sent'], ['repo', 'not-sent']]);
    expect(second[1]!.reason).toBe('the request failed (socket hang up)');
    expect(typeof second[0]!.reason).toBe('string');
  });

  it('sends no laptop report without a machine record, says why, and still sends the repo report', async () => {
    const none = controlPlane({ agents: [{ id: AGENT, machine: null }] });
    const out = await sendKeyReports(target(), { machine: { complete: true, findings: [] }, repo: { ref: 'github.com/acme/app', commit: 'c'.repeat(40), complete: true, defaultBranch: true, findings: [] } }, { fetchImpl: none.fetchImpl, lock: noRefreshLock });
    expect(out[0]).toEqual({ scope: 'machine', state: 'not-sent', reason: 'none of this machine\'s agents has a machine record (governagents init registers them)' });
    expect(out[1]).toMatchObject({ scope: 'repo', state: 'sent' });
    expect(reportBodies(none.sent)).toHaveLength(1);
    // /cli/me failing: the laptop reports are not sent, with its error as the reason
    const down = controlPlane({ meStatus: 503 });
    const failed = await sendKeyReports(target(), { machine: { complete: true, findings: [] }, project: { key: 'p', complete: true, findings: [] }, repo: null }, { fetchImpl: down.fetchImpl, lock: noRefreshLock });
    expect(failed.map((r) => [r.scope, r.state])).toEqual([['machine', 'not-sent'], ['project', 'not-sent']]);
    expect(failed[0]!.reason).toBe(failed[1]!.reason);
    expect(reportBodies(down.sent)).toHaveLength(0);
  });

  it('sends every finding (capacity limits: the server keeps its plan value and marks the report incomplete itself)', async () => {
    const cp = controlPlane();
    const many = Array.from({ length: 2001 }, (_, i) => finding(i));
    await sendKeyReports(target(), { machine: { complete: true, findings: many }, repo: { ref: 'github.com/acme/app', commit: 'd'.repeat(40), complete: true, defaultBranch: true, findings: many } }, { fetchImpl: cp.fetchImpl, lock: noRefreshLock });
    for (const body of reportBodies(cp.sent)) {
      expect((body.findings as unknown[]).length).toBe(2001);
      expect(body.complete).toBe(true);
    }
    // nothing to send: no request at all
    const quiet = controlPlane();
    expect(await sendKeyReports(target(), { machine: null, repo: null }, { fetchImpl: quiet.fetchImpl, lock: noRefreshLock })).toEqual([]);
    expect(quiet.sent).toHaveLength(0);
  });
});
