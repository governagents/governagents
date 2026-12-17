/**
 * The hook's offline log ("The offline log"),
 * in process:
 *
 *   - entries are DLP-redacted (the built-in detectors through the cedar-free
 *     `@governagents/policy/classify`), hash-chained in the evidence-log format,
 *     and the upload is anchored with a self-attested receipt signed by the
 *     agent key, which `verifyEvidenceBundle` accepts;
 *   - the log and its state are mode 0600 in a 0700 `logs` directory; a
 *     symlinked log is refused, and an offline allow that cannot be recorded
 *     becomes a deny;
 *   - parallel hooks append one chain (the lock);
 *   - a torn or edited log is moved aside and a new one starts with a
 *     `log.reset` entry; a 409 from the server does the same (`refused`);
 *   - a post event offline (the tool already ran: Claude Code PostToolUse,
 *     Cursor afterFileEdit) is not decided: it is logged as `event.recorded`
 *     and answered with the runtime's non-blocking output (review fix);
 *   - upload after reconnect: the first successful call uploads what is
 *     pending (signed, to `/t/{tenant}/agent/offline-log`), advances the
 *     cursor on the acknowledgement, never re-sends, waits 60 s after a
 *     failure, rotates a fully uploaded log past 1 MiB and continues the chain,
 *     and never changes or delays the online answer beyond its short settle.
 * Every key is generated per run; the secret-shaped values are AWS's published
 * example key id and obviously fake.
 */
import { afterAll, afterEach, describe, expect, it } from 'bun:test';
import { chmodSync, existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { lineHashFor, verifyEvidenceBundle, ZERO_HASH, type BundleEntry, type EvidenceBundle } from '@governagents/anchoring';
import { claudeCodeHooksV2, type HookEventV2 } from '@governagents/connectors/hooks';
import { runHook, type HookDeps, type HookIo } from '../src/hook/main';
import type { HeldBundle } from '../src/hook/offline';
import {
  buildUpload,
  checkChain,
  chainEntry,
  fileOfflineLog,
  MAX_ENTRY_AFTER_BYTES,
  OFFLINE_LOG_DIR_NAME,
  OFFLINE_LOG_FILE_NAME,
  offlineLogPath,
  recordOfflineDecision,
  ROTATE_OFFLINE_LOG_BYTES,
  UPLOAD_RETRY_AFTER_MS,
  type OfflineDecisionRecord,
  type OfflineLog,
} from '../src/hook/offline-log';
import type { OfflineLogUploadResult } from '../src/hook/transport';
import { AGENT_ID, TENANT, decision, hookSandbox, json, startStub, type Stub, type StubRequest } from './helpers/control-plane';
import { CURSOR_SHELL, PRE_TOOL_USE } from './helpers/hook';

const sandbox = hookSandbox();

it('QA-D11: offline hook evidence writes v2 without changing existing v1 entries', () => {
  const current = chainEntry({ seq: 1, prevHash: ZERO_HASH, tenant: TENANT, agentId: AGENT_ID, action: 'offline', resource: 'test', status: 200, ts: '2026-10-21T12:00:00.000Z', requestId: 'fixed', after: { z: 1, Z: 2 } });
  expect(current.hash_version).toBe(2);
  const old = { ...current };
  delete old.hash_version;
  old.line_hash = lineHashFor(old);
  expect(checkChain([old], ZERO_HASH).ok).toBe(true);
  const next = chainEntry({ seq: 2, prevHash: old.line_hash, tenant: TENANT, agentId: AGENT_ID, action: 'offline', resource: 'test', status: 200, ts: current.ts, after: { z: 1, Z: 2 } });
  expect(checkChain([old, next], ZERO_HASH).ok).toBe(true);
});
const dirs: string[] = [];
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); rmSync(sandbox.dir, { recursive: true, force: true }); });
let stub: Stub | null = null;
afterEach(() => { stub?.stop(); stub = null; });

const tmp = () => { const d = mkdtempSync(path.join(tmpdir(), 'sy-offline-log-')); dirs.push(d); return d; };
// Not AWS's documented AKIA…EXAMPLE id:.4a2 the secret catalog treats an EXAMPLE body as a placeholder.
const FAKE_KEY_ID = ['AKIA', 'TEST', 'NOTAREALKEY1'].join('');
const uid = process.getuid!();

const event = (input: Record<string, unknown> = { command: `aws s3 ls --access-key ${FAKE_KEY_ID} && mail jane@example.com` }): HookEventV2 => claudeCodeHooksV2.toEvent({ ...PRE_TOOL_USE, tool_input: input })!;
const MISSING: HeldBundle = { state: 'missing' };
const record = (extra: Partial<OfflineDecisionRecord> = {}): OfflineDecisionRecord => ({
  event: event(),
  verdict: { allow: false, reason: 'this hook cannot classify calls on this machine yet, so offline mode allows nothing' },
  held: MISSING,
  transportReason: 'governagents hook: the control plane at https://cp.example is unreachable (connection refused)',
  ...extra,
});
const logIn = (stateDir: string, now?: () => number): OfflineLog => fileOfflineLog({ file: offlineLogPath(stateDir), tenant: TENANT, agentId: AGENT_ID, uid, now });
const lines = (stateDir: string): BundleEntry[] => readFileSync(offlineLogPath(stateDir), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l) as BundleEntry);
const stateOf = (stateDir: string) => JSON.parse(readFileSync(`${offlineLogPath(stateDir)}.state`, 'utf8')) as Record<string, unknown>;
const ack = (body: string): OfflineLogUploadResult => {
  const b = JSON.parse(body) as { logId: string; bundle: EvidenceBundle };
  return { ok: true, ack: { logId: b.logId, fromSeq: b.bundle.range.fromSeq, toSeq: b.bundle.range.toSeq, accepted: b.bundle.entries.length, duplicates: 0, skipped: 0 } };
};

describe('entries: redacted, chained, signed', () => {
  it('writes the evidence-log entry format with the arguments and the reason redacted', async () => {
    const stateDir = tmp();
    const log = logIn(stateDir);
    const r = await log.append(record({ verdict: { allow: false, reason: `denied: key ${FAKE_KEY_ID} seen` } }));
    expect(r.ok).toBe(true);
    const raw = readFileSync(offlineLogPath(stateDir), 'utf8');
    expect(raw).not.toContain(FAKE_KEY_ID);
    expect(raw).not.toContain('jane@example.com');
    const [e] = lines(stateDir);
    expect(e).toMatchObject({ seq: 1, tenant_id: TENANT, actor: `agent:${AGENT_ID.toLowerCase()}`, role: 'operator', action: 'decision.denied', resource: 'coding-agent/shell', status: 403, prev_hash: ZERO_HASH });
    const after = e!.after as Record<string, unknown>;
    expect(after).toMatchObject({ runtime: 'claude-code', event: 'PreToolUse', toolName: 'Bash', family: 'shell', known: true, sessionId: 'sess-fixture', toolUseId: 'toolu_fixture', outcome: 'deny', bundle: { state: 'missing' } });
    expect(String(after.log)).toMatch(/^log_[0-9a-f]{32}$/);
    expect(JSON.stringify(after.arguments)).toContain('[REDACTED:secret]');
    expect(JSON.stringify(after.arguments)).toContain('[REDACTED:pii]');
    expect(after.dataClasses).toEqual(['pii', 'secret']);
    expect(after.reason).toBe('denied: key [REDACTED:secret] seen');
    // the transcript path is local only: never written
    expect(raw).not.toContain('transcript');
  });

  it('chains every entry from the zero hash, and the upload verifies offline with an anchor signed by the agent key', async () => {
    const stateDir = tmp();
    const log = logIn(stateDir);
    for (let i = 0; i < 3; i++) expect((await log.append(record())).ok).toBe(true);
    const entries = lines(stateDir);
    expect(entries.map((e) => e.seq)).toEqual([1, 2, 3]);
    expect(checkChain(entries, ZERO_HASH)).toEqual({ ok: true });
    expect(new Set(entries.map((e) => (e.after as { log: string }).log)).size).toBe(1);
    const { bundle } = buildUpload({ logId: (entries[0]!.after as { log: string }).log, tenant: TENANT, entries, priorHash: ZERO_HASH, privateKeyPem: sandbox.privateKeyPem, nowIso: new Date().toISOString() });
    const v = verifyEvidenceBundle(bundle);
    expect(v.ok).toBe(true);
    expect(v.unanchoredSeqs).toBeNull();
    expect(bundle.anchors[0]!.receipt).toMatchObject({ method: 'self', alg: 'ed25519', publicKey: sandbox.publicKey });
    // an edited entry no longer verifies
    const tampered = { ...bundle, entries: bundle.entries.map((e, i) => (i === 1 ? { ...e, action: 'decision.allowed' } : e)) };
    expect(verifyEvidenceBundle(tampered).ok).toBe(false);
  });

  it('caps an entry: long strings are cut, an oversized after keeps only the classes', async () => {
    const stateDir = tmp();
    const log = logIn(stateDir);
    await log.append(record({ event: event({ command: `echo ${'x'.repeat(10_000)}` }) }));
    const big: Record<string, string> = {};
    for (let i = 0; i < 40; i++) big[`k${i}`] = `${FAKE_KEY_ID} ${'y'.repeat(1_500)}`;
    await log.append(record({ event: event(big) }));
    const [first, second] = lines(stateDir);
    expect(String(((first!.after as Record<string, unknown>).arguments as { command: string }).command)).toMatch(/…\[truncated\]$/);
    expect(JSON.stringify(first!.after).length).toBeLessThan(MAX_ENTRY_AFTER_BYTES);
    expect((second!.after as Record<string, unknown>).arguments).toEqual({ truncated: true, classes: ['secret'] });
  });
});

describe('the files', () => {
  it('the log and its state are mode 0600 in a 0700 logs directory', async () => {
    const stateDir = tmp();
    await logIn(stateDir).append(record());
    expect(statSync(path.join(stateDir, OFFLINE_LOG_DIR_NAME)).mode & 0o777).toBe(0o700);
    expect(statSync(offlineLogPath(stateDir)).mode & 0o777).toBe(0o600);
    expect(statSync(`${offlineLogPath(stateDir)}.state`).mode & 0o777).toBe(0o600);
    expect(existsSync(`${offlineLogPath(stateDir)}.lock`)).toBe(false);
  });

  it('refuses a symlinked or group-writable log, and an offline allow that cannot be recorded becomes a deny', async () => {
    const stateDir = tmp();
    const target = path.join(tmp(), 'elsewhere.ndjson');
    writeFileSync(target, '');
    const file = offlineLogPath(stateDir);
    await logIn(stateDir).append(record()); // creates the directory
    rmSync(file);
    symlinkSync(target, file);
    const log = logIn(stateDir);
    expect((await log.append(record())).ok).toBe(false);
    expect(readFileSync(target, 'utf8')).toBe('');
    const allow = { allow: true, reason: 'an informational read, allowed offline (bundle sequence 4)' };
    expect(await recordOfflineDecision(log, record({ verdict: allow }))).toEqual({ allow: false, reason: expect.stringContaining('an offline allow must be recorded') });
    // a deny is printed whether or not it was recorded
    const deny = record().verdict;
    expect(await recordOfflineDecision(log, record())).toEqual(deny);
    expect(await recordOfflineDecision(null, record({ verdict: allow }))).toMatchObject({ allow: false });
    rmSync(file);
    writeFileSync(file, '');
    chmodSync(file, 0o664);
    expect((await logIn(stateDir).append(record())).ok).toBe(false);
    // a recorded allow stays an allow
    rmSync(file);
    expect(await recordOfflineDecision(logIn(stateDir), record({ verdict: allow }))).toEqual(allow);
  });

  it('parallel hooks append one chain', async () => {
    const stateDir = tmp();
    const results = await Promise.all(Array.from({ length: 12 }, () => logIn(stateDir).append(record())));
    expect(results.every((r) => r.ok)).toBe(true);
    const entries = lines(stateDir);
    expect(entries.map((e) => e.seq)).toEqual(Array.from({ length: 12 }, (_, i) => i + 1));
    expect(checkChain(entries, ZERO_HASH)).toEqual({ ok: true });
  });

  it('a lock left by a crashed hook is taken over once it is stale; a live one makes the append fail rather than wait', async () => {
    const stateDir = tmp();
    await logIn(stateDir).append(record());
    const lock = `${offlineLogPath(stateDir)}.lock`;
    writeFileSync(lock, '99999\n');
    expect(await logIn(stateDir).append(record())).toEqual({ ok: false, reason: 'the offline log is locked by another hook' });
    const old = new Date(Date.now() - 60_000);
    const { utimesSync } = await import('node:fs');
    utimesSync(lock, old, old);
    expect((await logIn(stateDir).append(record())).ok).toBe(true);
    expect(lines(stateDir)).toHaveLength(2);
  });

  it('a torn last line moves the log aside and starts a new one with a log.reset entry', async () => {
    const stateDir = tmp();
    const log = logIn(stateDir);
    await log.append(record());
    const oldLog = (lines(stateDir)[0]!.after as { log: string }).log;
    writeFileSync(offlineLogPath(stateDir), `${readFileSync(offlineLogPath(stateDir), 'utf8')}{"seq":2,"ts":`);
    expect((await log.append(record())).ok).toBe(true);
    const fresh = lines(stateDir);
    expect(fresh.map((e) => e.action)).toEqual(['log.reset', 'decision.denied']);
    expect(fresh[0]!.after).toMatchObject({ previousLog: oldLog, reason: 'the last line is incomplete' });
    expect((fresh[0]!.after as { log: string }).log).not.toBe(oldLog);
    expect(checkChain(fresh, ZERO_HASH)).toEqual({ ok: true });
    const aside = readdirSync(path.dirname(offlineLogPath(stateDir))).filter((f) => f.startsWith(`${OFFLINE_LOG_FILE_NAME}.broken-`));
    expect(aside).toHaveLength(1);
  });
});

describe('upload', () => {
  it('uploads what is pending once, advances the cursor on the acknowledgement, and rotates past 1 MiB', async () => {
    const stateDir = tmp();
    const log = logIn(stateDir);
    for (let i = 0; i < 3; i++) await log.append(record());
    const sent: string[] = [];
    const upload = async (b: string) => { sent.push(b); return ack(b); };
    expect(await log.uploadPending({ upload, privateKeyPem: sandbox.privateKeyPem })).toMatchObject({ status: 'uploaded', fromSeq: 1, toSeq: 3, more: false });
    expect(stateOf(stateDir)).toMatchObject({ uploadedSeq: 3, retryAfter: 0 });
    expect(await log.uploadPending({ upload, privateKeyPem: sandbox.privateKeyPem })).toEqual({ status: 'nothing' });
    await log.append(record());
    expect(await log.uploadPending({ upload, privateKeyPem: sandbox.privateKeyPem })).toMatchObject({ status: 'uploaded', fromSeq: 4, toSeq: 4 });
    const second = JSON.parse(sent[1]!) as { bundle: EvidenceBundle };
    expect(second.bundle.priorHash).toBe(lines(stateDir)[2]!.line_hash);
    expect(verifyEvidenceBundle(second.bundle).ok).toBe(true);
    // grow past the rotation size, upload everything (in batches of 200), then the file rotates
    const big: Record<string, string> = {};
    for (let i = 0; i < 6; i++) big[`k${i}`] = 'z'.repeat(1_900);
    while (statSync(offlineLogPath(stateDir)).size <= ROTATE_OFFLINE_LOG_BYTES) await log.append(record({ event: event(big) }));
    const head = lines(stateDir).at(-1)!;
    let out = await log.uploadPending({ upload, privateKeyPem: sandbox.privateKeyPem });
    while (out.status === 'uploaded' && out.more) out = await log.uploadPending({ upload, privateKeyPem: sandbox.privateKeyPem });
    expect(out).toMatchObject({ status: 'uploaded', toSeq: head.seq, more: false });
    expect(existsSync(`${offlineLogPath(stateDir)}.1`)).toBe(true);
    expect(existsSync(offlineLogPath(stateDir))).toBe(false);
    // the chain continues in the new file
    await log.append(record());
    const [next] = lines(stateDir);
    expect(next).toMatchObject({ seq: head.seq + 1, prev_hash: head.line_hash });
    expect((next!.after as { log: string }).log).toBe((head.after as { log: string }).log);
    out = await log.uploadPending({ upload, privateKeyPem: sandbox.privateKeyPem });
    expect(out).toMatchObject({ status: 'uploaded', fromSeq: head.seq + 1, toSeq: head.seq + 1 });
    expect((JSON.parse(sent.at(-1)!) as { bundle: EvidenceBundle }).bundle.priorHash).toBe(head.line_hash);
  });

  it('waits 60 s after a failed upload; a 409 from the server moves the log aside and starts a new one', async () => {
    const stateDir = tmp();
    let clock = 1_800_000_000_000;
    const log = logIn(stateDir, () => clock);
    await log.append(record());
    let calls = 0;
    const down = async (): Promise<OfflineLogUploadResult> => { calls += 1; return { ok: false, failure: { class: 'http', status: 503, reason: 'governagents hook: the control plane answered HTTP 503 to the offline log upload' } }; };
    expect(await log.uploadPending({ upload: down, privateKeyPem: sandbox.privateKeyPem })).toMatchObject({ status: 'failed' });
    expect(await log.uploadPending({ upload: down, privateKeyPem: sandbox.privateKeyPem })).toEqual({ status: 'later', until: clock + UPLOAD_RETRY_AFTER_MS });
    expect(calls).toBe(1);
    clock += UPLOAD_RETRY_AFTER_MS;
    const conflict = async (): Promise<OfflineLogUploadResult> => { calls += 1; return { ok: false, failure: { class: 'http', status: 409, reason: 'governagents hook: the control plane answered HTTP 409 to the offline log upload: offline-log-conflict' } }; };
    expect(await log.uploadPending({ upload: conflict, privateKeyPem: sandbox.privateKeyPem })).toMatchObject({ status: 'reset' });
    expect(calls).toBe(2);
    const fresh = lines(stateDir);
    expect(fresh.map((e) => e.action)).toEqual(['log.reset']);
    expect(String((fresh[0]!.after as { reason: string }).reason)).toContain('offline-log-conflict');
    expect(readdirSync(path.dirname(offlineLogPath(stateDir))).some((f) => f.startsWith(`${OFFLINE_LOG_FILE_NAME}.refused-`))).toBe(true);
  });

  it('a hook that was never offline does not touch the disk', async () => {
    const stateDir = tmp();
    expect(await logIn(stateDir).uploadPending({ upload: async () => { throw new Error('never'); }, privateKeyPem: sandbox.privateKeyPem })).toEqual({ status: 'nothing' });
    expect(existsSync(path.join(stateDir, OFFLINE_LOG_DIR_NAME))).toBe(false);
  });
});

describe('the hook: log offline, upload after reconnect', () => {
  function io(stdin: string): HookIo {
    const started = performance.now();
    return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
  }
  const deps = (url: string, stateDir: string, extra: Partial<HookDeps> = {}): Partial<HookDeps> => ({
    loadConfig: () => ({ ok: true, config: sandbox.config(url, { stateDir }) }),
    readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
    notifier: { notify: () => {} },
    ...extra,
  });
  const closedUrl = () => { const s = startStub(() => json({})); const u = s.url; s.stop(); return u; };
  const stdin = JSON.stringify(PRE_TOOL_USE);
  const ackFor = (req: StubRequest) => {
    const b = req.json as { logId: string; bundle: EvidenceBundle };
    return json({ logId: b.logId, fromSeq: b.bundle.range.fromSeq, toSeq: b.bundle.range.toSeq, accepted: b.bundle.entries.length, duplicates: 0, skipped: 0 });
  };

  it('an offline deny is logged; the next successful call uploads it signed, once, without changing its answer', async () => {
    const stateDir = tmp();
    const offline = await runHook(['claude-code', '--timeout', '10'], io(stdin), deps(closedUrl(), stateDir));
    expect(offline.exitCode).toBe(2);
    expect(offline.reason).toContain('offline mode denies this call');
    expect(lines(stateDir).map((e) => e.action)).toEqual(['decision.denied']);
    stub = startStub((req) => (req.path.endsWith('/agent/offline-log') ? ackFor(req) : json(decision({ outcome: 'allow' }))), { publicKey: sandbox.publicKey });
    const online = await runHook(['claude-code', '--timeout', '10'], io(stdin), deps(stub.url, stateDir));
    expect(online.exitCode).toBe(0);
    const uploads = stub.requests.filter((r) => r.path === `/t/${TENANT}/agent/offline-log`);
    expect(uploads).toHaveLength(1);
    expect(uploads[0]!.method).toBe('POST');
    expect(uploads[0]!.signed).toBe(true);
    const body = uploads[0]!.json as { logId: string; bundle: EvidenceBundle };
    expect(body.logId).toBe((lines(stateDir)[0]!.after as { log: string }).log);
    expect(verifyEvidenceBundle(body.bundle).ok).toBe(true);
    expect(stateOf(stateDir)).toMatchObject({ uploadedSeq: 1 });
    // nothing pending: the next call sends no upload
    await runHook(['claude-code', '--timeout', '10'], io(stdin), deps(stub.url, stateDir));
    expect(stub.requests.filter((r) => r.path.endsWith('/agent/offline-log'))).toHaveLength(1);
  });

  it('an upload that hangs never holds the hook past its short settle', async () => {
    const stateDir = tmp();
    await runHook(['claude-code', '--timeout', '10'], io(stdin), deps(closedUrl(), stateDir));
    stub = startStub((req) => (req.path.endsWith('/agent/offline-log') ? new Promise<Response>(() => {}) : json(decision({ outcome: 'allow' }))), { publicKey: sandbox.publicKey });
    const started = performance.now();
    const online = await runHook(['claude-code', '--timeout', '10'], io(stdin), deps(stub.url, stateDir));
    expect(online.exitCode).toBe(0);
    expect(performance.now() - started).toBeLessThan(4_000);
    expect(stateOf(stateDir)).toMatchObject({ uploadedSeq: 0 });
  });

  it('a post event offline is recorded, not denied: event.recorded, and the runtime\'s non-blocking answer', async () => {
    const stateDir = tmp();
    const post = { ...PRE_TOOL_USE, hook_event_name: 'PostToolUse', tool_response: { stdout: 'done', stderr: '', interrupted: false } };
    const claude = await runHook(['claude-code', '--timeout', '10'], io(JSON.stringify(post)), deps(closedUrl(), stateDir));
    expect([claude.exitCode, claude.stdout]).toEqual([0, '']);
    expect(claude.reason).toContain('offline mode recorded this event (the tool already ran)');
    expect(claude.stderr).not.toContain('denies');
    const edit = { ...CURSOR_SHELL, hook_event_name: 'afterFileEdit', command: undefined, file_path: '/workspace/fixture/src/app.ts', edits: [{ old_string: 'a', new_string: 'b' }] };
    const cursor = await runHook(['cursor', '--timeout', '10'], io(JSON.stringify(edit)), deps(closedUrl(), stateDir));
    expect([cursor.exitCode, cursor.stdout]).toEqual([0, '']);
    const entries = lines(stateDir);
    expect(entries.map((e) => [e.action, e.status, (e.after as { phase: string; outcome: string }).phase, (e.after as { outcome: string }).outcome])).toEqual([
      ['event.recorded', 200, 'post', 'recorded'],
      ['event.recorded', 200, 'post', 'recorded'],
    ]);
    expect(checkChain(entries, ZERO_HASH)).toEqual({ ok: true });
    // a pre event in the same state is still decided (and denied before this feature)
    const pre = await runHook(['claude-code', '--timeout', '10'], io(stdin), deps(closedUrl(), stateDir));
    expect(pre.exitCode).toBe(2);
    expect(lines(stateDir).map((e) => e.action)).toEqual(['event.recorded', 'event.recorded', 'decision.denied']);
  });

  it('an HTTP error on the first POST is never offline and logs nothing', async () => {
    const stateDir = tmp();
    stub = startStub(() => json({ error: 'unavailable' }, 503));
    const r = await runHook(['claude-code', '--timeout', '10'], io(stdin), deps(stub.url, stateDir));
    expect(r.exitCode).toBe(2);
    expect(existsSync(offlineLogPath(stateDir))).toBe(false);
    expect(lstatSync(stateDir).isDirectory()).toBe(true);
  });
});
