/**
 * The agent's keys on the machine (`src/agent/keys.ts`), the
 * registration and rotation flows over the CLI-token client (`src/agent/register.ts`) and
 * `decisions tail` on a CLI login (`src/commands/decisions.ts`).
 *
 *   - the machine id is created once (0600 in a 0700 directory) and only its sha256 is sent;
 *   - the agent key is generated on the machine, written 0600 in a 0700 `keys` directory under a
 *     pending name, renamed to the agent id the server answers with, and its fingerprint key is
 *     created beside it; only the public key is sent; an installed key is never replaced outside a
 *     rotation; a symlinked or group-readable file is refused;
 *   - a re-run with the known agent sends the same key; `key-rotation-required` leaves no pending
 *     key behind;
 *   - rotation: the new key is installed with the old one kept until the confirm; declined, the old
 *     key is back and nothing is confirmed; `fresh-login-required` installs nothing;
 *   - `decisions tail --once` reads `GET /cli/decisions` with a CLI login.
 * Every key here is generated for the test; nothing is a real credential.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { CliApiError } from '../src/api/client';
import { agentKeyPath, ensureMachineId, generatePendingAgentKey, installAgentKey, loadAgentKey, MACHINE_ID_FILE, publicKeyFromPem } from '../src/agent/keys';
import { registerAgent, rotateAgentKey } from '../src/agent/register';
import { decisionsMain } from '../src/commands/decisions';

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
function stateDir(): string {
  const root = mkdtempSync(path.join(tmpdir(), 'swy-keys-'));
  dirs.push(root);
  return path.join(root, '.governagents');
}
const mode = (p: string) => lstatSync(p).mode & 0o777;
const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;

const AGENT_ID = '11111111-2222-4333-8444-555555555555';

interface Call { method: string; path: string; body: unknown }

/** A fake of the server's CLI routes, enough for the flows: one agent per runtime, rotation, confirm. */
function fakeServer(opts: { rotationRequired?: boolean; freshLogin?: boolean } = {}) {
  const calls: Call[] = [];
  const keys: Array<{ id: string; publicKey: string; active: boolean }> = [];
  const client = {
    async request<T>(method: string, apiPath: string, body?: unknown): Promise<T> {
      calls.push({ method, path: apiPath, body });
      if (method === 'POST' && apiPath === '/cli/agents') {
        const b = body as { publicKey: string };
        const same = keys.find((k) => k.active && k.publicKey === b.publicKey);
        if (opts.rotationRequired && !same) throw new CliApiError('POST /cli/agents → HTTP 409', 409, { code: 'invalid-input', reason: 'key-rotation-required', agentId: AGENT_ID });
        let key = same;
        if (!key) { key = { id: crypto.randomUUID(), publicKey: b.publicKey, active: true }; keys.push(key); }
        return { agent: { id: AGENT_ID, slug: 'claude-code-dev-abcdef', runtime: 'claude-code', status: 'active' }, key: { id: key.id, fingerprint: 'ed25519:test' }, machine: { id: 'machine-1', hostname: 'dev' }, created: !same, keyAdded: !same, seat: { id: 'seat-1', kind: 'user', overCap: false, created: !same }, tenant: { slug: 'acme' }, apiBase: 'https://app.example.test' } as T;
      }
      const start = apiPath.match(/^\/cli\/agents\/([^/]+)\/keys$/);
      if (method === 'POST' && start) {
        if (opts.freshLogin) throw new CliApiError('HTTP 403', 403, { code: 'forbidden', reason: 'fresh-login-required', maxAgeSeconds: 600 });
        const key = { id: crypto.randomUUID(), publicKey: (body as { publicKey: string }).publicKey, active: true };
        keys.push(key);
        return { agent: { id: start[1] }, key: { id: key.id, fingerprint: 'ed25519:new' }, previousKeyIds: keys.filter((k) => k.id !== key.id && k.active).map((k) => k.id) } as T;
      }
      const confirm = apiPath.match(/^\/cli\/agents\/([^/]+)\/keys\/([^/]+)\/confirm$/);
      if (method === 'POST' && confirm) {
        const revoked = keys.filter((k) => k.active && k.id !== confirm[2]);
        for (const k of revoked) k.active = false;
        return { confirmed: true, revokedKeyIds: revoked.map((k) => k.id) } as T;
      }
      throw new CliApiError(`${method} ${apiPath} → HTTP 404`, 404, {});
    },
  };
  return { client, calls, keys };
}

describe('the machine id and the agent key files', () => {
  it('creates the machine id once, 0600 in a 0700 directory, and returns only its sha256', () => {
    const dir = stateDir();
    const first = ensureMachineId(dir, { uid });
    if (!first.ok) throw new Error(first.reason);
    expect(first.created).toBe(true);
    const id = readFileSync(path.join(dir, MACHINE_ID_FILE), 'utf8').trim();
    expect(id).toMatch(/^[0-9a-f]{64}$/);
    expect(first.machineKeyHash).toBe(createHash('sha256').update(id).digest('hex'));
    expect(first.machineKeyHash).not.toBe(id);
    expect(mode(path.join(dir, MACHINE_ID_FILE))).toBe(0o600);
    expect(mode(dir)).toBe(0o700);
    const second = ensureMachineId(dir, { uid });
    expect(second).toMatchObject({ ok: true, created: false, machineKeyHash: first.machineKeyHash });
  });

  it('refuses a machine id that is group-readable or a symbolic link, and never repairs it', () => {
    const dir = stateDir();
    ensureMachineId(dir, { uid });
    chmodSync(path.join(dir, MACHINE_ID_FILE), 0o644);
    expect(ensureMachineId(dir, { uid })).toMatchObject({ ok: false, reason: expect.stringContaining('0600') });
    const other = stateDir();
    ensureMachineId(other, { uid });
    rmSync(path.join(other, MACHINE_ID_FILE));
    const target = path.join(path.dirname(other), 'elsewhere');
    writeFileSync(target, `${'a'.repeat(64)}\n`, { mode: 0o600 });
    symlinkSync(target, path.join(other, MACHINE_ID_FILE));
    expect(ensureMachineId(other, { uid })).toMatchObject({ ok: false, reason: expect.stringContaining('not a regular file') });
  });

  it('writes the agent key 0600 in a 0700 keys directory, renames it to the agent id, creates the fingerprint key, and never replaces an installed key outside a rotation', () => {
    const dir = stateDir();
    const pending = generatePendingAgentKey(dir, { uid });
    if (!pending.ok) throw new Error(pending.reason);
    expect(mode(pending.key.file)).toBe(0o600);
    expect(mode(path.join(dir, 'keys'))).toBe(0o700);
    expect(publicKeyFromPem(readFileSync(pending.key.file, 'utf8'))).toBe(pending.key.publicKey);
    const installed = installAgentKey(pending.key, AGENT_ID, { uid });
    if (!installed.ok) throw new Error(installed.reason);
    expect(installed.keyPath).toBe(agentKeyPath(dir, AGENT_ID)!);
    expect(mode(installed.keyPath)).toBe(0o600);
    expect(existsSync(pending.key.file)).toBe(false);
    expect(installed.fingerprintKey).toMatchObject({ ok: true, created: true });
    expect(mode(path.join(dir, 'keys', `${AGENT_ID}.fpkey`))).toBe(0o600);
    expect(loadAgentKey(dir, AGENT_ID, { uid })).toMatchObject({ ok: true, publicKey: pending.key.publicKey });

    const another = generatePendingAgentKey(dir, { uid });
    if (!another.ok) throw new Error(another.reason);
    expect(installAgentKey(another.key, AGENT_ID, { uid })).toMatchObject({ ok: false, reason: expect.stringContaining('rotation') });
    expect(loadAgentKey(dir, AGENT_ID, { uid })).toMatchObject({ ok: true, publicKey: pending.key.publicKey });
    expect(installAgentKey(another.key, '../escape', { uid })).toMatchObject({ ok: false });
    chmodSync(installed.keyPath, 0o640);
    expect(loadAgentKey(dir, AGENT_ID, { uid })).toMatchObject({ ok: false, reason: expect.stringContaining('0600') });
  });
});

describe('registering and rotating over the CLI token', () => {
  it('sends only the public key and the machine-id hash; installs the key under the agent id; a re-run sends the same key', async () => {
    const dir = stateDir();
    const server = fakeServer();
    const r = await registerAgent({ client: server.client, stateDir: dir, uid, device: { hostname: 'dev', os: 'darwin', arch: 'arm64' } }, 'claude-code');
    expect(r).toMatchObject({ status: 'registered', agentId: AGENT_ID, created: true, keyPath: agentKeyPath(dir, AGENT_ID)! });
    const sent = server.calls[0]!;
    const machineId = readFileSync(path.join(dir, MACHINE_ID_FILE), 'utf8').trim();
    const privateKey = readFileSync(agentKeyPath(dir, AGENT_ID)!, 'utf8');
    expect(sent.body).toMatchObject({ runtime: 'claude-code', machine: { machineKeyHash: createHash('sha256').update(machineId).digest('hex'), hostname: 'dev', os: 'darwin', arch: 'arm64' } });
    const wire = JSON.stringify(sent.body);
    expect(wire).not.toContain(machineId);
    expect(wire).not.toContain('PRIVATE KEY');
    expect(wire).not.toContain(privateKey.split('\n')[1]!);
    expect((sent.body as { publicKey: string }).publicKey).toBe(publicKeyFromPem(privateKey));

    const again = await registerAgent({ client: server.client, stateDir: dir, uid }, 'claude-code', { knownAgentId: AGENT_ID });
    expect(again).toMatchObject({ status: 'registered', created: false, keyPath: agentKeyPath(dir, AGENT_ID)! });
    expect((server.calls[1]!.body as { publicKey: string }).publicKey).toBe((sent.body as { publicKey: string }).publicKey);
    expect(readdirSync(path.join(dir, 'keys')).filter((f) => f.startsWith('pending-'))).toEqual([]);
  });

  it('a known key the server holds on another agent (key-exists: that agent was retired): registers again with a new key', async () => {
    const dir = stateDir();
    const server = fakeServer();
    await registerAgent({ client: server.client, stateDir: dir, uid }, 'claude-code');
    const known = server.calls[0]!.body as { publicKey: string };
    const NEW_ID = '99999999-2222-4333-8444-555555555555';
    const calls: unknown[] = [];
    const client = {
      async request<T>(method: string, apiPath: string, body?: unknown): Promise<T> {
        calls.push(body);
        if ((body as { publicKey: string }).publicKey === known.publicKey) throw new CliApiError('HTTP 409', 409, { reason: 'key-exists' });
        const answer = await server.client.request<{ agent: { id: string } }>(method, apiPath, body);
        return { ...answer, agent: { ...answer.agent, id: NEW_ID } } as T;
      },
    };
    const r = await registerAgent({ client, stateDir: dir, uid }, 'claude-code', { knownAgentId: AGENT_ID });
    expect(calls.length).toBe(2);
    expect((calls[1] as { publicKey: string }).publicKey).not.toBe(known.publicKey);
    expect(r).toMatchObject({ status: 'registered', agentId: NEW_ID, keyPath: agentKeyPath(dir, NEW_ID)! });
    expect(loadAgentKey(dir, NEW_ID, { uid })).toMatchObject({ ok: true, publicKey: (calls[1] as { publicKey: string }).publicKey });
  });

  it('key-rotation-required: reported, and no pending key is left behind', async () => {
    const dir = stateDir();
    const server = fakeServer({ rotationRequired: true });
    expect(await registerAgent({ client: server.client, stateDir: dir, uid }, 'cursor')).toEqual({ status: 'rotation-required', agentId: AGENT_ID });
    expect(readdirSync(path.join(dir, 'keys'))).toEqual([]);
  });

  it('rotation: the new key is installed and the old kept until the confirm; declined, the old key is back and nothing is confirmed', async () => {
    const dir = stateDir();
    const server = fakeServer();
    await registerAgent({ client: server.client, stateDir: dir, uid }, 'claude-code');
    const oldPem = readFileSync(agentKeyPath(dir, AGENT_ID)!, 'utf8');

    let seenDuringConfirm: string | null = null;
    const declined = await rotateAgentKey({ client: server.client, stateDir: dir, uid, confirm: async () => { seenDuringConfirm = readFileSync(agentKeyPath(dir, AGENT_ID)!, 'utf8'); return false; } }, AGENT_ID);
    expect(declined).toEqual({ status: 'declined', agentId: AGENT_ID });
    expect(seenDuringConfirm).not.toBe(oldPem);
    expect(readFileSync(agentKeyPath(dir, AGENT_ID)!, 'utf8')).toBe(oldPem);
    expect(server.calls.some((c) => c.path.endsWith('/confirm'))).toBe(false);

    const confirmed = await rotateAgentKey({ client: server.client, stateDir: dir, uid, confirm: async () => true }, AGENT_ID);
    expect(confirmed).toMatchObject({ status: 'confirmed', agentId: AGENT_ID, keyPath: agentKeyPath(dir, AGENT_ID)! });
    const newPem = readFileSync(agentKeyPath(dir, AGENT_ID)!, 'utf8');
    expect(newPem).not.toBe(oldPem);
    expect(mode(agentKeyPath(dir, AGENT_ID)!)).toBe(0o600);
    expect(existsSync(`${agentKeyPath(dir, AGENT_ID)!.slice(0, -4)}.pem.previous`)).toBe(false);
    // The server holds one active key: the one this machine now signs with.
    expect(server.keys.filter((k) => k.active).map((k) => k.publicKey)).toEqual([publicKeyFromPem(newPem)]);
  });

  it('fresh-login-required: nothing is installed, the old key stays', async () => {
    const dir = stateDir();
    const ok = fakeServer();
    await registerAgent({ client: ok.client, stateDir: dir, uid }, 'claude-code');
    const before = readFileSync(agentKeyPath(dir, AGENT_ID)!, 'utf8');
    const server = fakeServer({ freshLogin: true });
    expect(await rotateAgentKey({ client: server.client, stateDir: dir, uid, confirm: async () => true }, AGENT_ID)).toEqual({ status: 'fresh-login-required', agentId: AGENT_ID });
    expect(readFileSync(agentKeyPath(dir, AGENT_ID)!, 'utf8')).toBe(before);
    expect(readdirSync(path.join(dir, 'keys')).filter((f) => f.startsWith('pending-'))).toEqual([]);
  });
});

describe('decisions tail with a CLI login', () => {
  it('reads GET /cli/decisions through the login, names the agent by slug, and falls back to the API token without one', async () => {
    const lines: string[] = [];
    const asked: number[] = [];
    const code = await decisionsMain(['tail', '--once', '--limit', '5'], {
      cliSource: async () => async (limit) => { asked.push(limit); return [{ id: 'd2', createdAt: '2026-10-19T10:00:02Z', toolName: 'claude-code/Bash', outcome: 'denied', mode: 'enforce', agentId: 'a1', agentSlug: 'claude-code-dev' }, { id: 'd1', createdAt: '2026-10-19T10:00:01Z', toolName: 'claude-code/Read', outcome: 'allowed', mode: 'enforce', agentId: 'a1', agentSlug: 'claude-code-dev' }]; },
      envSource: () => { throw new Error('the API token path must not be used while a CLI login exists'); },
      write: (l) => lines.push(l),
    });
    expect(code).toBe(0);
    expect(asked).toEqual([5]);
    expect(lines).toEqual(['2026-10-19T10:00:01Z allowed enforce claude-code/Read claude-code-dev', '2026-10-19T10:00:02Z denied  enforce claude-code/Bash claude-code-dev']);

    const fallback: string[] = [];
    await decisionsMain(['tail', '--once'], { cliSource: async () => null, envSource: () => async () => [{ id: 'x', createdAt: 't', toolName: 'github/get_issue', outcome: 'allowed', mode: 'observe', agentId: 'agent-1' }], write: (l) => fallback.push(l) });
    expect(fallback).toEqual(['t allowed observe github/get_issue agent-1']);
    expect(await decisionsMain(['nope'], {})).toBe('usage');
  });
});
