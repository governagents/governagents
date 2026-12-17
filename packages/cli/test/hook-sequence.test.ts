/**
 * No network, no database.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { fileSequenceStore, newSequenceEpoch, nextSequence, parseSequenceFile, SEQUENCE_FILE_NAME } from '../src/hook/sequence';
import { createTransport, HOOK_META_FIELDS, signedBody } from '../src/hook/transport';
import { decisionAfter } from '../src/hook/offline-log';

const AGENT = '11111111-1111-4111-8111-111111111111';
const OTHER = '22222222-2222-4222-8222-222222222222';
const dirs: string[] = [];
const freshDir = () => { const d = mkdtempSync(path.join(tmpdir(), 'swy-seq-')); dirs.push(d); return d; };
afterEach(() => { for (const d of dirs.splice(0)) { try { chmodSync(d, 0o700); } catch { /* gone */ } rmSync(d, { recursive: true, force: true }); } });

describe('record numbers (pure)', () => {
  it('a missing, unreadable or foreign file starts a new epoch at 1', () => {
    expect(parseSequenceFile(null, AGENT)).toBeNull();
    expect(parseSequenceFile('{not json', AGENT)).toBeNull();
    const epoch = newSequenceEpoch();
    expect(epoch).toMatch(/^sq_[0-9a-f]{32}$/);
    const stored = JSON.stringify({ v: 1, agentId: AGENT, epoch, next: 7 });
    expect(parseSequenceFile(stored, AGENT)).toEqual({ v: 1, agentId: AGENT, epoch, next: 7 });
    expect(parseSequenceFile(stored, OTHER)).toBeNull();
    expect(parseSequenceFile(JSON.stringify({ v: 1, agentId: AGENT, epoch, next: 0 }), AGENT)).toBeNull();
    const first = nextSequence(null, AGENT, () => 'sq_00000000000000000000000000000001');
    expect(first.taken).toEqual({ epoch: 'sq_00000000000000000000000000000001', seq: 1 });
    expect(first.store.next).toBe(2);
    expect(nextSequence(first.store, AGENT).taken).toEqual({ epoch: 'sq_00000000000000000000000000000001', seq: 2 });
  });
});

describe('the sequence file', () => {
  it('hands out 1, 2, 3 in one epoch, kept across store instances', () => {
    const dir = freshDir();
    const a = fileSequenceStore(dir, AGENT).take();
    const b = fileSequenceStore(dir, AGENT).take();
    const c = fileSequenceStore(dir, AGENT).take();
    expect([a?.seq, b?.seq, c?.seq]).toEqual([1, 2, 3]);
    expect(new Set([a?.epoch, b?.epoch, c?.epoch]).size).toBe(1);
    const saved = JSON.parse(readFileSync(path.join(dir, SEQUENCE_FILE_NAME), 'utf8')) as { next: number };
    expect(saved.next).toBe(4);
  });

  it('a damaged file starts a new epoch (the server shows the numbering started again)', () => {
    const dir = freshDir();
    const before = fileSequenceStore(dir, AGENT).take()!;
    writeFileSync(path.join(dir, SEQUENCE_FILE_NAME), 'garbage', { mode: 0o600 });
    const after = fileSequenceStore(dir, AGENT).take()!;
    expect(after.seq).toBe(1);
    expect(after.epoch).not.toBe(before.epoch);
  });

  it('a runtime\'s own agent keeps its own file', () => {
    const dir = freshDir();
    fileSequenceStore(dir, AGENT).take();
    expect(fileSequenceStore(dir, OTHER, { fileName: `${SEQUENCE_FILE_NAME}.copilot-vscode` }).take()?.seq).toBe(1);
    expect(fileSequenceStore(dir, AGENT).take()?.seq).toBe(2);
  });

  it('a store that cannot be written gives no number, never an error', () => {
    if (process.getuid?.() === 0) return; // root writes anywhere
    const dir = freshDir();
    chmodSync(dir, 0o500);
    expect(fileSequenceStore(dir, AGENT).take()).toBeNull();
  });
});

describe('the number in the signed body', () => {
  it('rides as swayantra_seq and swayantra_seq_epoch; a payload\'s own copies are dropped', () => {
    expect(HOOK_META_FIELDS).toContain('swayantra_seq');
    expect(HOOK_META_FIELDS).toContain('swayantra_seq_epoch');
    const body = JSON.parse(signedBody({ a: 1, swayantra_seq: 99, swayantra_seq_epoch: 'forged-epoch' }, 'inv_0123456789abcdef', null, null, { epoch: 'sq_00000000000000000000000000000002', seq: 5 }));
    expect(body).toEqual({ a: 1, swayantra_invocation_id: 'inv_0123456789abcdef', swayantra_seq: 5, swayantra_seq_epoch: 'sq_00000000000000000000000000000002' });
    // Without a number the body is exactly as before (an older server, a store that failed).
    expect(JSON.parse(signedBody({ a: 1, swayantra_seq: 99 }, 'inv_0123456789abcdef', null))).toEqual({ a: 1, swayantra_invocation_id: 'inv_0123456789abcdef' });
  });

  it('one invocation takes one number: a transport retry carries the same', async () => {
    let takes = 0;
    const bodies: string[] = [];
    let calls = 0;
    const fetchFake = (async (_url: string, init: { body?: string }) => {
      bodies.push(String(init.body));
      calls += 1;
      if (calls === 1) throw Object.assign(new Error('reset'), { code: 'ECONNRESET' });
      return { status: 200, headers: new Headers({ 'content-type': 'application/json' }), text: async () => JSON.stringify({ outcome: 'allow', reason: 'ok', decisionId: null, approvalId: null, statusUrl: null, channels: [], expiresAt: null, hookWaitSeconds: null }) };
    }) as unknown as Parameters<typeof createTransport>[0]['fetch'];
    const { generateKeyPairSync } = await import('node:crypto');
    const { privateKey } = generateKeyPairSync('ed25519');
    const tr = createTransport({ config: { origin: 'https://app.example.com', tenant: 'acme', agentId: AGENT }, runtime: 'claude-code', privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), invocationId: 'inv_0123456789abcdef', now: () => 0, fetch: fetchFake, sleep: async () => {}, sequence: () => { takes += 1; return { epoch: 'sq_00000000000000000000000000000003', seq: 41 }; } });
    await tr.postEvent({ hook_event_name: 'PreToolUse' }, { deadlineAt: 10_000 });
    expect(takes).toBe(1);
    expect(bodies.length).toBeGreaterThanOrEqual(1);
    for (const b of bodies) expect(JSON.parse(b)).toMatchObject({ swayantra_seq: 41, swayantra_seq_epoch: 'sq_00000000000000000000000000000003' });
  });
});

describe('the number in the offline log', () => {
  it('an offline record carries its number, so its upload accounts for it', () => {
    const after = decisionAfter('log_0123456789abcdef0123456789abcdef', {
      event: { runtime: 'claude-code', eventName: 'PreToolUse', phase: 'pre', toolName: 'Bash', family: 'shell', known: true, sessionId: 's-1', toolUseId: 't-1', cwd: '/tmp', args: { command: 'ls' } } as never,
      verdict: { allow: false, reason: 'offline' },
      held: { state: 'missing' },
      transportReason: 'unreachable',
      sequence: { epoch: 'sq_00000000000000000000000000000004', seq: 9 },
    });
    expect(after.sequence).toEqual({ epoch: 'sq_00000000000000000000000000000004', seq: 9 });
  });
});
