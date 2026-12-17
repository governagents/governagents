/**
 * The attempt store and lost-reply recovery in the hook ("Recovery from a lost reply"):
 *
 *   - `~/.governagents/attempts.json` is written at mode 0600; a file that is a
 *     symlink, writable by others, owned by someone else or unreadable holds
 *     no attempts.
 *   - The reuse rules: an attempt is created for each approval and stored
 *     before the approved re-POST is sent; it is reused on transport retries
 *     (the same body) and on a model re-run only while it never printed
 *     allow; once allow is printed it is marked used first, so a later run of
 *     the same command is a new attempt and is gated again. A live claim keeps
 *     a concurrent run off it; a stale one does not. A final deny retires it.
 *   - `attemptKey` is the command (description excluded), scoped to tenant,
 *     agent and session.
 *   - In `runHook` against a stub control plane: the re-POST carries
 *     `swayantra_attempt_id`; a lost reply keeps the attempt and says to
 *     re-run; the re-run names the approval and the attempt on its first POST
 *     and prints the approved allow; the call's post event names the attempt;
 *     a consumed-elsewhere status denies without a re-POST; an attempt that
 *     cannot be marked used is never printed as allowed.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { chmodSync, existsSync, mkdtempSync, readFileSync, statSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { claudeCodeAllowJson, claudeCodeHooksV2 } from '@governagents/connectors/hooks';
import { ATTEMPT_TTL_MS, ATTEMPTS_FILE_NAME, attemptKey, fileAttemptStore, MAX_ATTEMPTS, newAttemptId, parseAttemptsFile, pruneAttempts, type AttemptClaim, type AttemptStore, type HookAttempt } from '../src/hook/attempts';
import { approvedAllowReason, ATTEMPT_NOT_RECORDED_REASON, consumedElsewhereReason, runHook, type HookDeps, type HookIo } from '../src/hook/main';
import { denyJson } from '../src/hook/deny';
import { hookFetch, type HookFetch } from '../src/hook/http-client';
import { TENANT, approvalStatus, decision, hookSandbox, json, startStub, type Stub, type StubRequest } from './helpers/control-plane';
import { PRE_TOOL_USE } from './helpers/hook';

const APPROVAL = '0b9c8d7e-1f2a-4b3c-9d4e-5f6a7b8c9d0e';
const OTHER = '1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f';
const SCOPE = { tenant: TENANT, agentId: 'agt_hook_test' };
const event = (over: Partial<{ sessionId: string; rawInput: unknown; cwd: string; args: Record<string, unknown> }> = {}) => ({
  runtime: 'claude-code', family: 'shell', toolName: 'Bash', rawInput: 'terraform destroy -auto-approve', args: { command: 'terraform destroy -auto-approve' }, cwd: '/workspace/fixture', sessionId: 'sess-fixture', ...over,
});
const stateDir = () => mkdtempSync(path.join(tmpdir(), 'sy-attempts-'));
const claim = (by = 'inv_a', until = Date.now() + 60_000, pid = process.pid): AttemptClaim => ({ by, pid, until });
const fileOf = (dir: string) => path.join(dir, ATTEMPTS_FILE_NAME);
const stored = (dir: string): HookAttempt[] => parseAttemptsFile(existsSync(fileOf(dir)) ? readFileSync(fileOf(dir), 'utf8') : null);

describe('attemptKey: the command, scoped', () => {
  it('is stable, ignores the description and key order, and differs by command, session, cwd, timeout, tenant and agent', () => {
    const k = attemptKey(event(), SCOPE);
    expect(k).toMatch(/^[0-9a-f]{64}$/);
    expect(attemptKey(event(), SCOPE)).toBe(k);
    const obj = (o: Record<string, unknown>) => attemptKey(event({ rawInput: o }), SCOPE);
    expect(obj({ file_path: '/a', content: 'x', description: 'one' })).toBe(obj({ content: 'x', file_path: '/a', description: 'two' }));
    for (const other of [
      attemptKey(event({ rawInput: 'terraform destroy' }), SCOPE),
      attemptKey(event({ sessionId: 'sess-2' }), SCOPE),
      attemptKey(event({ cwd: '/elsewhere' }), SCOPE),
      attemptKey(event({ args: { command: 'terraform destroy -auto-approve', timeout: 60_000 } }), SCOPE),
      attemptKey(event(), { ...SCOPE, tenant: 'other' }),
      attemptKey(event(), { ...SCOPE, agentId: 'agt_other' }),
    ]) expect(other).not.toBe(k);
  });
});

describe('the attempt store (~/.governagents/attempts.json)', () => {
  const key = attemptKey(event(), SCOPE);

  it('creates one attempt per approval, stored at mode 0600 before it is returned', () => {
    const dir = stateDir();
    const store = fileAttemptStore(dir, { uid: process.getuid!() });
    const a = store.forApproval(key, APPROVAL.toUpperCase(), claim(), Date.now(), null)!;
    expect(a.id).toMatch(/^att_[0-9a-f]{32}$/);
    expect(a.approvalId).toBe(APPROVAL);
    expect(stored(dir).map((x) => x.id)).toEqual([a.id]);
    expect(statSync(fileOf(dir)).mode & 0o777).toBe(0o600);
    // the same invocation asking again for the same approval keeps it; another approval gets its own
    expect(store.forApproval(key, APPROVAL, claim(), Date.now(), null)!.id).toBe(a.id);
    expect(store.forApproval(key, OTHER, claim(), Date.now(), null)!.id).not.toBe(a.id);
    expect(existsSync(`${fileOf(dir)}.lock`)).toBe(false);
  });

  it('a model re-run reuses an unused attempt; once allow was printed (marked used) it is a new attempt', () => {
    const dir = stateDir();
    const store = fileAttemptStore(dir);
    const a = store.forApproval(key, APPROVAL, claim('inv_1'), Date.now(), null)!;
    store.release(a.id, 'inv_1', { retire: false }, Date.now());
    const reused = store.reuse(key, claim('inv_2'), Date.now());
    expect(reused).toMatchObject({ id: a.id, approvalId: APPROVAL, claimedBy: 'inv_2' });
    expect(store.markUsed(a.id, Date.now(), 'toolu_2')).toBe(true);
    expect(store.reuse(key, claim('inv_3'), Date.now())).toBeNull();
    expect(store.usedFor('toolu_2', Date.now())).toMatchObject({ id: a.id, approvalId: APPROVAL });
    expect(store.usedFor('toolu_other', Date.now())).toBeNull();
    // another command never reuses it
    expect(store.reuse(attemptKey(event({ rawInput: 'rm -rf /' }), SCOPE), claim('inv_4'), Date.now())).toBeNull();
  });

  it('a live claim keeps a concurrent run off the attempt; an expired claim or a dead process does not', () => {
    const dir = stateDir();
    let alive = true;
    const store = fileAttemptStore(dir, { alive: () => alive });
    const a = store.forApproval(key, APPROVAL, claim('inv_1', Date.now() + 60_000, 999_999), Date.now(), null)!;
    expect(store.reuse(key, claim('inv_2'), Date.now())).toBeNull();
    // the same approval for the concurrent run is a second attempt, never the held one
    const second = store.forApproval(key, APPROVAL, claim('inv_2'), Date.now(), null)!;
    expect(second.id).not.toBe(a.id);
    store.release(second.id, 'inv_2', { retire: true }, Date.now());
    alive = false;
    expect(store.reuse(key, claim('inv_3'), Date.now())?.id).toBe(a.id);
    alive = true;
    store.release(a.id, 'inv_3', { retire: false }, Date.now());
    const b = store.forApproval(key, OTHER, claim('inv_4', Date.now() - 1, 999_999), Date.now(), null)!;
    expect(store.reuse(key, claim('inv_5'), Date.now())?.id).toBe(b.id);
  });

  it('a release by another invocation keeps its claim; retire removes the attempt', () => {
    const dir = stateDir();
    const store = fileAttemptStore(dir);
    const a = store.forApproval(key, APPROVAL, claim('inv_1'), Date.now(), null)!;
    store.release(a.id, 'inv_other', { retire: false }, Date.now());
    expect(stored(dir)[0]!.claimedBy).toBe('inv_1');
    store.release(a.id, 'inv_1', { retire: true }, Date.now());
    expect(stored(dir)).toEqual([]);
  });

  it('expired, used and old attempts are pruned; at most MAX_ATTEMPTS are kept', () => {
    const now = Date.now();
    const base = (i: number, over: Partial<HookAttempt> = {}): HookAttempt => ({ id: newAttemptId(), key, approvalId: APPROVAL, createdAt: now - 1_000 + i, expiresAt: null, usedAt: null, usedFor: null, claimedBy: null, claimPid: null, claimUntil: null, ...over });
    expect(pruneAttempts([base(0, { createdAt: now - ATTEMPT_TTL_MS })], now)).toEqual([]);
    expect(pruneAttempts([base(0, { usedAt: now - 2 * 60 * 60_000 })], now)).toEqual([]);
    expect(pruneAttempts([base(0, { expiresAt: now - 5 * 60_000 })], now)).toEqual([]);
    expect(pruneAttempts([base(0, { expiresAt: now + 60_000 })], now)).toHaveLength(1);
    expect(pruneAttempts(Array.from({ length: MAX_ATTEMPTS + 5 }, (_, i) => base(i)), now)).toHaveLength(MAX_ATTEMPTS);
    // an attempt past its approval's expiry is never reused
    const dir = stateDir();
    const store = fileAttemptStore(dir);
    const a = store.forApproval(key, APPROVAL, claim('inv_1'), now, now + 1_000)!;
    store.release(a.id, 'inv_1', { retire: false }, now);
    expect(store.reuse(key, claim('inv_2'), now + 2_000)).toBeNull();
  });

  it('a symlinked, group-writable, foreign or corrupt file holds no attempts', () => {
    const now = Date.now();
    const good = JSON.stringify({ v: 1, attempts: [{ id: newAttemptId(), key, approvalId: APPROVAL, createdAt: now, expiresAt: null, usedAt: null, usedFor: null, claimedBy: null, claimPid: null, claimUntil: null }] });
    const dir = stateDir();
    writeFileSync(fileOf(dir), good, { mode: 0o600 });
    expect(fileAttemptStore(dir).reuse(key, claim(), now)).not.toBeNull();
    const writable = stateDir();
    writeFileSync(fileOf(writable), good, { mode: 0o600 });
    chmodSync(fileOf(writable), 0o622);
    expect(fileAttemptStore(writable).reuse(key, claim(), now)).toBeNull();
    const linked = stateDir();
    const target = path.join(linked, 'elsewhere.json');
    writeFileSync(target, good, { mode: 0o600 });
    symlinkSync(target, fileOf(linked));
    expect(fileAttemptStore(linked).reuse(key, claim(), now)).toBeNull();
    const foreign = stateDir();
    writeFileSync(fileOf(foreign), good, { mode: 0o600 });
    expect(fileAttemptStore(foreign, { uid: process.getuid!() + 1 }).reuse(key, claim(), now)).toBeNull();
    expect(parseAttemptsFile('not json')).toEqual([]);
    expect(parseAttemptsFile(JSON.stringify({ v: 2, attempts: [] }))).toEqual([]);
    expect(parseAttemptsFile(JSON.stringify({ v: 1, attempts: [{ id: 'att_bad', key, approvalId: APPROVAL }] }))).toEqual([]);
  });

  it('a held lock (another writer) makes the operation give up safely; a stale lock is taken over', () => {
    const dir = stateDir();
    const store = fileAttemptStore(dir);
    writeFileSync(`${fileOf(dir)}.lock`, '1\n');
    expect(store.forApproval(key, APPROVAL, claim(), Date.now(), null)).toBeNull();
    expect(store.markUsed('att_00000000000000000000000000000000', Date.now(), null)).toBe(false);
    const old = new Date(Date.now() - 60_000);
    utimesSync(`${fileOf(dir)}.lock`, old, old);
    expect(store.forApproval(key, APPROVAL, claim(), Date.now(), null)).not.toBeNull();
  });
});

// ---------------------------------------------------------------------------
// The hook, against a stub control plane
// ---------------------------------------------------------------------------

const sandbox = hookSandbox();
let stub: Stub | null = null;
afterEach(() => { stub?.stop(); stub = null; });

function io(stdin: string): HookIo {
  const started = performance.now();
  return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); }, status: () => {} };
}
function deps(url: string, store: AttemptStore | null, extra: Partial<HookDeps> = {}): Partial<HookDeps> {
  return {
    loadConfig: () => ({ ok: true, config: sandbox.config(url, { source: 'managed' }) }),
    readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
    notifier: { notify: () => {} },
    attemptStore: () => store,
    ...extra,
  };
}
const hooksPath = `/t/${TENANT}/hooks/claude-code`;
const posts = (s: Stub) => s.requests.filter((r) => r.method === 'POST' && r.path === hooksPath);
const waitFor = (id = APPROVAL) => decision({ outcome: 'wait', approvalId: id, statusUrl: `/t/${TENANT}/agent/approvals/${id}`, channels: ['slack'], expiresAt: new Date(Date.now() + 3_600_000).toISOString(), hookWaitSeconds: 5, reason: 'approval required' });
const payload = (toolUseId: string, phase: 'pre' | 'post' = 'pre') => JSON.stringify(phase === 'pre' ? { ...PRE_TOOL_USE, tool_use_id: toolUseId } : { ...PRE_TOOL_USE, hook_event_name: 'PostToolUse', tool_use_id: toolUseId, tool_response: { stdout: 'ok' } });

/** A fetch that drops every reply to a POST whose body names an approval (the server answered; the hook never sees it). */
function droppingFetch(drop: (body: string) => boolean): HookFetch {
  const real = hookFetch(null);
  return async (url, init) => {
    const res = await real(url, init);
    if (init.method === 'POST' && typeof init.body === 'string' && drop(init.body)) {
      await res.text();
      throw Object.assign(new Error('the request timed out'), { name: 'TimeoutError', code: 'ETIMEDOUT' });
    }
    return res;
  };
}

describe('lost-reply recovery in the hook', () => {
  it('the approved re-POST carries the attempt stored before it was sent; the allow is printed after it is marked used', async () => {
    const dir = stateDir();
    const store = fileAttemptStore(dir);
    let storedAtRepost: HookAttempt[] = [];
    stub = startStub((req) => {
      if (req.method === 'GET') return json(approvalStatus(APPROVAL, 'approved'));
      if (!req.json?.swayantra_approval_id) return json(waitFor());
      storedAtRepost = stored(dir);
      return json(decision({ outcome: 'allow', approvalId: APPROVAL }));
    }, { publicKey: sandbox.publicKey });
    const r = await runHook(['claude-code', '--timeout', '60'], io(payload('toolu_1')), deps(stub.url, store));
    expect(r.exitCode).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual(claudeCodeAllowJson(approvedAllowReason(APPROVAL)));
    const [first, again] = posts(stub);
    expect(first!.json).not.toHaveProperty('swayantra_attempt_id');
    expect(again!.signed).toBe(true);
    expect(String(again!.json!.swayantra_attempt_id)).toMatch(/^att_[0-9a-f]{32}$/);
    expect(storedAtRepost.map((a): unknown[] => [a.id, a.approvalId, a.usedAt])).toEqual([[again!.json!.swayantra_attempt_id, APPROVAL, null]]);
    expect(stored(dir)[0]).toMatchObject({ id: again!.json!.swayantra_attempt_id, usedFor: 'toolu_1' });
    expect(stored(dir)[0]!.usedAt).not.toBeNull();
  });

  it('a lost reply keeps the attempt; the re-run names it and prints the approved allow; its post event names it; a later run is gated again', async () => {
    const dir = stateDir();
    const store = fileAttemptStore(dir);
    let consumedBy: string | null = null;
    stub = startStub((req) => {
      if (req.method === 'GET') return json(approvalStatus(APPROVAL, 'approved', consumedBy ? { consumed: true, consumedByAttempt: consumedBy } : {}));
      const named = req.json?.swayantra_approval_id;
      if (req.json?.hook_event_name === 'PostToolUse') return json(decision({ outcome: 'allow', reason: 'Govern Agents: recorded' }));
      if (!named) return json(waitFor());
      // the server consumes on the first named POST and replays for the same attempt afterwards
      consumedBy ??= String(req.json!.swayantra_attempt_id);
      return req.json!.swayantra_attempt_id === consumedBy ? json(decision({ outcome: 'allow', approvalId: APPROVAL })) : json(decision({ outcome: 'deny', reason: 'denied: the approval for this exact request was already used; it is single-use' }));
    }, { publicKey: sandbox.publicKey });
    // 1: the re-POST's reply (and its transport retry) is lost
    const lost = await runHook(['claude-code', '--timeout', '60'], io(payload('toolu_1')), deps(stub.url, store, { fetch: droppingFetch((b) => b.includes('swayantra_approval_id')) }));
    expect(lost.exitCode).toBe(2);
    expect(lost.reason).toContain(`approval ${APPROVAL} may already have been used for this call: re-run the exact same command within 2 minutes`);
    expect(posts(stub).filter((p) => p.json!.swayantra_approval_id).length).toBe(2); // the re-POST and its one transport retry, the same attempt
    const attempt = posts(stub).find((p) => p.json!.swayantra_approval_id)!.json!.swayantra_attempt_id;
    expect(posts(stub).filter((p) => p.json!.swayantra_approval_id).every((p) => p.json!.swayantra_attempt_id === attempt)).toBe(true);
    expect(stored(dir)).toMatchObject([{ id: attempt, approvalId: APPROVAL, usedAt: null, claimedBy: null }]);
    // 2: the model re-runs the same command (a new tool use, a new invocation): the first POST names the approval and the attempt
    const before = posts(stub).length;
    const recovered = await runHook(['claude-code', '--timeout', '60'], io(payload('toolu_2')), deps(stub.url, store));
    expect(recovered.exitCode).toBe(0);
    expect(JSON.parse(recovered.stdout)).toEqual(claudeCodeAllowJson(approvedAllowReason(APPROVAL)));
    const rerun = posts(stub).slice(before);
    expect(rerun.length).toBe(1);
    expect(rerun[0]!.json).toMatchObject({ swayantra_approval_id: APPROVAL, swayantra_attempt_id: attempt });
    expect(stored(dir)[0]).toMatchObject({ id: attempt, usedFor: 'toolu_2' });
    // 3: the call's post event names the attempt that printed allow for it
    const postBefore = posts(stub).length;
    const postRun = await runHook(['claude-code', '--timeout', '60'], io(payload('toolu_2', 'post')), deps(stub.url, store));
    expect(postRun.exitCode).toBe(0);
    expect(posts(stub)[postBefore]!.json).toMatchObject({ hook_event_name: 'PostToolUse', swayantra_approval_id: APPROVAL, swayantra_attempt_id: attempt });
    // 4: a later run of the same command is a new attempt: its first POST names nothing, and it waits again
    consumedBy = String(attempt);
    const laterBefore = posts(stub).length;
    const later = await runHook(['claude-code', '--timeout', '60'], io(payload('toolu_3')), deps(stub.url, store));
    expect(posts(stub)[laterBefore]!.json).not.toHaveProperty('swayantra_approval_id');
    // the status says another attempt used the approval: denied without a re-POST
    expect(later.exitCode).toBe(2);
    expect(later.reason).toBe(consumedElsewhereReason(APPROVAL));
    expect(posts(stub).length).toBe(laterBefore + 1);
  });

  it('a transport retry recovers inside the invocation when only the first reply is lost', async () => {
    const dir = stateDir();
    const store = fileAttemptStore(dir);
    stub = startStub((req) => {
      if (req.method === 'GET') return json(approvalStatus(APPROVAL, 'approved'));
      return req.json?.swayantra_approval_id ? json(decision({ outcome: 'allow', approvalId: APPROVAL })) : json(waitFor());
    }, { publicKey: sandbox.publicKey });
    let dropped = 0;
    const r = await runHook(['claude-code', '--timeout', '60'], io(payload('toolu_1')), deps(stub.url, store, { fetch: droppingFetch((b) => b.includes('swayantra_approval_id') && dropped++ === 0) }));
    expect(r.exitCode).toBe(0);
    const named = posts(stub).filter((p) => p.json!.swayantra_approval_id);
    expect(named.length).toBe(2);
    expect(named[0]!.body).toBe(named[1]!.body); // the same signed body: the same invocation and attempt
    expect(stored(dir)[0]!.usedAt).not.toBeNull();
  });

  it('a deny for the reused attempt retires it, so the next run asks again', async () => {
    const dir = stateDir();
    const store = fileAttemptStore(dir);
    // the key the hook computes from the adapter's event for this payload
    const key = attemptKey(claudeCodeHooksV2.toEvent(JSON.parse(payload('toolu_9')))!, SCOPE);
    const a = store.forApproval(key, APPROVAL, claim('inv_old'), Date.now(), null)!;
    store.release(a.id, 'inv_old', { retire: false }, Date.now());
    stub = startStub((req) => (req.json?.swayantra_approval_id ? json(decision({ outcome: 'deny', reason: 'denied: the approval for this exact request was already used; it is single-use' })) : json(decision({ outcome: 'deny', reason: 'denied by policy' }))), { publicKey: sandbox.publicKey });
    const r = await runHook(['claude-code', '--timeout', '60'], io(payload('toolu_9')), deps(stub.url, store));
    expect(r.exitCode).toBe(2);
    expect(posts(stub)[0]!.json).toMatchObject({ swayantra_approval_id: APPROVAL, swayantra_attempt_id: a.id });
    expect(stored(dir)).toEqual([]);
    await runHook(['claude-code', '--timeout', '60'], io(payload('toolu_10')), deps(stub.url, store));
    expect(posts(stub)[1]!.json).not.toHaveProperty('swayantra_approval_id');
  });

  it('an attempt that cannot be marked used is never printed as allowed, and is kept for the re-run', async () => {
    const dir = stateDir();
    const real = fileAttemptStore(dir);
    const store: AttemptStore = { ...real, markUsed: () => false };
    stub = startStub((req) => {
      if (req.method === 'GET') return json(approvalStatus(APPROVAL, 'approved'));
      return req.json?.swayantra_approval_id ? json(decision({ outcome: 'allow', approvalId: APPROVAL })) : json(waitFor());
    }, { publicKey: sandbox.publicKey });
    const r = await runHook(['claude-code', '--timeout', '60'], io(payload('toolu_1')), deps(stub.url, store));
    expect(r.exitCode).toBe(2);
    expect(JSON.parse(r.stdout)).toEqual(denyJson('claude-code', ATTEMPT_NOT_RECORDED_REASON));
    expect(stored(dir)).toMatchObject([{ approvalId: APPROVAL, usedAt: null, claimedBy: null }]);
  });

  it('without a store the hook still works, without an attempt id (no recovery, as before this feature)', async () => {
    stub = startStub((req) => {
      if (req.method === 'GET') return json(approvalStatus(APPROVAL, 'approved'));
      return req.json?.swayantra_approval_id ? json(decision({ outcome: 'allow', approvalId: APPROVAL })) : json(waitFor());
    }, { publicKey: sandbox.publicKey });
    const r = await runHook(['claude-code', '--timeout', '60'], io(payload('toolu_1')), deps(stub.url, null));
    expect(r.exitCode).toBe(0);
    expect(posts(stub)[1]!.json).not.toHaveProperty('swayantra_attempt_id');
  });

  it('a status consumed by another attempt denies without a re-POST', async () => {
    const dir = stateDir();
    stub = startStub((req: StubRequest) => (req.method === 'GET' ? json(approvalStatus(APPROVAL, 'approved', { consumed: true, consumedByAttempt: 'att_someoneelse0000000000000000000' })) : json(waitFor())), { publicKey: sandbox.publicKey });
    const r = await runHook(['claude-code', '--timeout', '60'], io(payload('toolu_1')), deps(stub.url, fileAttemptStore(dir)));
    expect(r.exitCode).toBe(2);
    expect(r.reason).toBe(consumedElsewhereReason(APPROVAL));
    expect(posts(stub).length).toBe(1);
    expect(stored(dir)).toEqual([]);
  });
});
