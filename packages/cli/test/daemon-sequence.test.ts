import { afterEach, describe, expect, it } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateAgentKeypair, verifySignedRequest } from '@governagents/agent-identity';
import { daemonApi, daemonNumberer, daemonSequenceFileName } from '../src/daemon/control-plane';
import { DaemonError } from '../src/daemon/protocol';
import type { HookConfig } from '../src/hook/config';
import type { HookFetch } from '../src/hook/http-client';

// The daemon numbers its own records (lease requests) in the agent's `daemon` stream.
const AGENT = '11111111-2222-4333-8444-555555555555';
const OTHER = '66666666-7777-4888-9999-000000000000';
const dirs: string[] = [];
const tempDir = () => { const d = mkdtempSync(join(tmpdir(), 'swy-daemon-seq-')); dirs.push(d); return d; };
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

const config = (stateDir?: string): HookConfig => ({
  source: 'user', path: '/fixture/config.json', origin: 'https://fixture.invalid', tenant: 'acme', agentId: AGENT,
  keyPath: '/fixture/key.pem', pinnedHost: 'fixture.invalid', bundlePublicKeys: [], caFile: null, osUser: 'fixture',
  ...(stateDir ? { stateDir } : {}),
} as HookConfig);

const LEASE = { sessionId: 'session-1', source: 'returned', argvHash: 'a'.repeat(64) };
const ISSUED = { kind: 'issued', leaseId: '11111111-1111-4111-8111-111111111111', secret: 'fixture', provider: 'static', expiresAt: null, leaseExpiresAt: new Date(Date.now() + 60_000).toISOString(), scope: {} };

interface Sent { method: string; path: string; body: string; headers: Record<string, string> }

function api(stateDir: string, reply: (sent: Sent) => { status: number; body: unknown }) {
  const key = generateAgentKeypair();
  const sent: Sent[] = [];
  const fetch: HookFetch = async (url, init) => {
    const s: Sent = { method: String(init.method), path: new URL(String(url)).pathname, body: String(init.body ?? ''), headers: init.headers as Record<string, string> };
    sent.push(s);
    const r = reply(s);
    return { status: r.status, headers: new Headers(), text: async () => JSON.stringify(r.body) };
  };
  const client = daemonApi({ loadConfig: () => ({ ok: true, config: config(stateDir) }), readKey: () => ({ ok: true, pem: key.privateKeyPem }), fetch, number: daemonNumberer() });
  return { client, sent, key };
}

const numberOf = (body: string): { seq?: unknown; epoch?: unknown } => {
  const v = JSON.parse(body || '{}') as Record<string, unknown>;
  return { seq: v.swayantra_seq, epoch: v.swayantra_seq_epoch };
};

describe('daemonNumberer (the daemon stream)', () => {
  it('numbers each agent in its own file, keeping the epoch across instances', () => {
    const dir = tempDir();
    const n = daemonNumberer({ dir });
    const a = [n(AGENT, config()), n(AGENT, config()), daemonNumberer({ dir })(AGENT, config())];
    expect(a.map((x) => x?.seq)).toEqual([1, 2, 3]);
    expect(new Set(a.map((x) => x?.epoch)).size).toBe(1);
    expect(a[0]!.epoch).toMatch(/^sq_[0-9a-f]{32}$/);
    expect(n(OTHER, config())?.seq).toBe(1);
    const stored = JSON.parse(readFileSync(join(dir, daemonSequenceFileName(AGENT)), 'utf8'));
    expect(stored).toMatchObject({ v: 1, agentId: AGENT, next: 4 });
  });

  it('uses the configuration\'s state directory when no directory is given, and gives none without one', () => {
    const dir = tempDir();
    expect(daemonNumberer()(AGENT, config(dir))?.seq).toBe(1);
    expect(readFileSync(join(dir, daemonSequenceFileName(AGENT)), 'utf8')).toContain(AGENT);
    expect(daemonNumberer()(AGENT, config())).toBeNull();
  });

  it('gives no number for a malformed agent id or a store it cannot write (fail-safe)', () => {
    const dir = tempDir();
    expect(daemonNumberer({ dir })('agt_not_a_uuid', config())).toBeNull();
    expect(daemonNumberer({ dir })('../../etc/passwd', config())).toBeNull();
    const file = join(dir, 'a-file');
    writeFileSync(file, 'x');
    expect(daemonNumberer({ dir: join(file, 'below') })(AGENT, config())).toBeNull();
  });
});

describe('numbered lease requests', () => {
  it('numbers each lease request inside the signed body; a status read takes no number', async () => {
    const dir = tempDir();
    const { client, sent, key } = api(dir, (s) => ({ status: 200, body: s.method === 'GET' ? { status: 'open', killSwitch: false, agentStatus: 'active' } : ISSUED }));
    await client.request('claude-code', 'POST', '/leases/fetch', LEASE);
    await client.request('claude-code', 'GET', `/leases/${ISSUED.leaseId}/status`);
    await client.request('claude-code', 'POST', '/leases/fetch', LEASE);
    expect(sent.map((s) => s.method)).toEqual(['POST', 'GET', 'POST']);
    expect(numberOf(sent[0]!.body).seq).toBe(1);
    expect(sent[1]!.body).toBe('');
    expect(numberOf(sent[2]!.body).seq).toBe(2);
    expect(numberOf(sent[2]!.body).epoch).toBe(numberOf(sent[0]!.body).epoch);
    // The lease fields are unchanged beside the number.
    expect(JSON.parse(sent[0]!.body)).toMatchObject(LEASE);
    // The signature covers the numbered body.
    const header = (name: string) => Object.entries(sent[0]!.headers).find(([k]) => k.toLowerCase() === name.toLowerCase())?.[1];
    expect(verifySignedRequest({ method: 'POST', path: sent[0]!.path, body: sent[0]!.body, header, publicKey: key.publicKey }).ok).toBe(true);
  });

  it('keeps leases working on a server that refuses the number fields: resent once without them, then unnumbered', async () => {
    const dir = tempDir();
    const { client, sent } = api(dir, (s) => (numberOf(s.body).seq !== undefined ? { status: 400, body: { error: 'bad-request' } } : { status: 200, body: ISSUED }));
    const errors: string[] = [];
    const write = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((line: string) => { errors.push(String(line)); return true; }) as typeof process.stderr.write;
    try {
      expect((await client.request('claude-code', 'POST', '/leases/fetch', LEASE)).kind).toBe('issued');
      expect((await client.request('claude-code', 'POST', '/leases/fetch', LEASE)).kind).toBe('issued');
    } finally {
      process.stderr.write = write;
    }
    expect(sent.map((s) => numberOf(s.body).seq)).toEqual([1, undefined, undefined]);
    expect(errors.join('')).toContain('does not take numbered lease requests');
  });

  it('a request the server refuses either way stays refused, and numbering continues', async () => {
    const dir = tempDir();
    let refuse = true;
    const { client, sent } = api(dir, () => (refuse ? { status: 400, body: { error: 'bad-request' } } : { status: 200, body: ISSUED }));
    await expect(client.request('claude-code', 'POST', '/leases/fetch', LEASE)).rejects.toBeInstanceOf(DaemonError);
    refuse = false;
    await client.request('claude-code', 'POST', '/leases/fetch', LEASE);
    expect(sent.map((s) => numberOf(s.body).seq)).toEqual([1, undefined, 2]);
  });

  it('a daemon without a numberer sends the lease request as before', async () => {
    const key = generateAgentKeypair();
    const bodies: string[] = [];
    const client = daemonApi({
      loadConfig: () => ({ ok: true, config: config(tempDir()) }), readKey: () => ({ ok: true, pem: key.privateKeyPem }),
      fetch: async (_url, init) => { bodies.push(String(init.body)); return { status: 200, headers: new Headers(), text: async () => JSON.stringify(ISSUED) }; },
    });
    await client.request('claude-code', 'POST', '/leases/fetch', LEASE);
    expect(Object.keys(JSON.parse(bodies[0]!)).sort()).toEqual(['argvHash', 'sessionId', 'source']);
  });
});
