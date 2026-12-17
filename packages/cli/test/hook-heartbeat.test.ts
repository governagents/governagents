/**
 * The SessionStart heartbeat (`../src/hook/heartbeat.ts`).
 *
 *   - the body is exactly four fields of the hook's own (runtime, event, hook version, install mode); a managed
 *     config is `managed`, a user config `user`; the version is this build's (`governagents --version`);
 *   - on a session start the hook writes the 1.4 answer first and sends the heartbeat signed with the runtime's
 *     agent key, to `/t/{tenant}/agent/heartbeat` of the configured origin; nothing of the runtime's payload
 *     (transcript path, model, cwd, the session id) is in it;
 *   - the heartbeat never changes the answer and never holds the hook past its short budget: a server that never
 *     answers, a missing key (nothing is sent) and an unreadable CA (nothing is sent) all answer exit 0 with the note.
 * The server side (strict schema, storage, audit) is `apps/app/test/agent-heartbeat.test.ts`.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { verifySignedRequest } from '@governagents/agent-identity';
import { runHook, SESSION_START_CONTEXT, type HookDeps, type HookIo } from '../src/hook/main';
import { currentHookVersion, HEARTBEAT_BUDGET_MS, HEARTBEAT_EVENT, heartbeatBody, installModeOf } from '../src/hook/heartbeat';
import type { HookFetch } from '../src/hook/http-client';
import { buildInfo } from '../src/version';
import { AGENT_ID, TENANT, hookSandbox, json, startStub, type Stub } from './helpers/control-plane';

const sandbox = hookSandbox();
let stub: Stub | null = null;
afterEach(() => { stub?.stop(); stub = null; });

const START = { session_id: 'sess-hb-secret-id', transcript_path: '/home/dev/.claude/projects/x.jsonl', cwd: '/home/dev/private-app', permission_mode: 'default', hook_event_name: 'SessionStart', source: 'startup', model: 'model-fixture' };
const ANSWER = { hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: SESSION_START_CONTEXT } };

function io(stdin: string) {
  const started = performance.now();
  const order: string[] = [];
  const value: HookIo = {
    readStdin: async () => stdin,
    write: async () => { order.push('answer'); },
    now: () => performance.now() - started,
    setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); },
  };
  return { io: value, order, elapsed: () => performance.now() - started };
}

const deps = (url: string, extra: Partial<HookDeps> = {}): Partial<HookDeps> => ({
  loadConfig: () => ({ ok: true, config: sandbox.config(url) }),
  readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
  notifier: { notify: () => {} },
  ...extra,
});

describe('heartbeatBody', () => {
  it('is exactly the runtime, the event, this build\'s version and the install mode', async () => {
    expect(await currentHookVersion()).toBe(buildInfo().version);
    const body = heartbeatBody('cursor', { source: 'user' }, await currentHookVersion());
    expect(body).toEqual({ runtime: 'cursor', event: HEARTBEAT_EVENT, hookVersion: buildInfo().version, installMode: 'user' });
    expect(Object.keys(body).sort()).toEqual(['event', 'hookVersion', 'installMode', 'runtime']);
    expect(installModeOf({ source: 'managed' })).toBe('managed');
    expect(heartbeatBody('codex', { source: 'managed' }, '9.9.9')).toEqual({ runtime: 'codex', event: 'SessionStart', hookVersion: '9.9.9', installMode: 'managed' });
  });
});

describe('the session start sends the heartbeat', () => {
  it('signed with the agent key, to the configured tenant\'s agent route, after the answer, with nothing of the payload', async () => {
    stub = startStub(() => json({ recorded: true, at: new Date().toISOString(), changed: true }), { publicKey: sandbox.publicKey });
    const run = io(JSON.stringify(START));
    const r = await runHook(['claude-code', '--timeout', '600'], run.io, deps(stub.url));
    expect([r.exitCode, JSON.parse(r.stdout)]).toEqual([0, ANSWER]);
    expect(stub.requests).toHaveLength(1);
    const beat = stub.requests[0]!;
    expect(`${beat.method} ${beat.path}`).toBe(`POST /t/${TENANT}/agent/heartbeat`);
    expect(beat.signed).toBe(true);
    expect(verifySignedRequest({ method: 'POST', path: beat.path, body: beat.body, header: (n) => beat.headers.get(n) ?? undefined, publicKey: sandbox.publicKey }).ok).toBe(true);
    expect(beat.headers.get('x-swayantra-agent')).toBe(AGENT_ID);
    // And the runtime the payload detection resolved (no --installed-by on this command, so no label).
    expect(beat.json).toEqual({ runtime: 'claude-code', event: 'SessionStart', hookVersion: buildInfo().version, installMode: 'user', payloadRuntime: 'claude-code' });
    for (const leaked of ['sess-hb-secret-id', '/home/dev', 'model-fixture', 'transcript', 'startup']) expect({ leaked, sent: beat.body.includes(leaked) }).toEqual({ leaked, sent: false });
    expect(run.order).toEqual(['answer']);
  });

  it('a managed config reports managed', async () => {
    stub = startStub(() => json({ recorded: true, changed: false }), { publicKey: sandbox.publicKey });
    await runHook(['claude-code', '--timeout', '600'], io(JSON.stringify(START)).io, deps(stub.url, { loadConfig: () => ({ ok: true, config: sandbox.config(stub!.url, { source: 'managed' }) }) }));
    expect(stub.requests[0]!.json).toMatchObject({ installMode: 'managed' });
  });

  it('never changes the answer: a server that never answers is cut off within the budget; a missing key or an unreadable CA sends nothing', async () => {
    const calls: string[] = [];
    const hanging: HookFetch = (url, init) => {
      calls.push(url);
      return new Promise((_, reject) => { init.signal?.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' }))); });
    };
    const slow = io(JSON.stringify(START));
    const r = await runHook(['claude-code', '--timeout', '600'], slow.io, deps('https://cp.example.test', { fetch: hanging }));
    expect([r.exitCode, JSON.parse(r.stdout)]).toEqual([0, ANSWER]);
    expect(calls).toEqual([`https://cp.example.test/t/${TENANT}/agent/heartbeat`]);
    expect(slow.order).toEqual(['answer']);
    expect(slow.elapsed()).toBeLessThan(HEARTBEAT_BUDGET_MS + 1_500);

    const noKey: string[] = [];
    const record: HookFetch = async (url) => { noKey.push(url); return { status: 200, headers: new Headers(), text: async () => '{}' } as never; };
    const missing = await runHook(['claude-code', '--timeout', '600'], io(JSON.stringify(START)).io, deps('https://cp.example.test', { fetch: record, readKey: () => ({ ok: false, reason: 'governagents hook: the agent key is missing' }) }));
    expect([missing.exitCode, JSON.parse(missing.stdout)]).toEqual([0, ANSWER]);
    const badCa = await runHook(['claude-code', '--timeout', '600'], io(JSON.stringify(START)).io, deps('https://cp.example.test', { fetch: record, loadConfig: () => ({ ok: true, config: sandbox.config('https://cp.example.test', { caFile: '/nonexistent/ca.pem' }) }), readCa: () => ({ ok: false, reason: 'no ca' }) }));
    expect([badCa.exitCode, JSON.parse(badCa.stdout)]).toEqual([0, ANSWER]);
    expect(noKey).toEqual([]);
  });

  it('an HTTP error from the server changes nothing in the answer', async () => {
    stub = startStub(() => json({ error: 'invalid-input' }, 400), { publicKey: sandbox.publicKey });
    const r = await runHook(['cursor', '--timeout', '600'], io(JSON.stringify({ conversation_id: 'c', generation_id: 'g', cursor_version: '1.7.0', workspace_roots: ['/w'], hook_event_name: 'sessionStart' })).io, deps(stub.url));
    expect([r.exitCode, JSON.parse(r.stdout)]).toEqual([0, { additional_context: SESSION_START_CONTEXT }]);
    expect(stub.requests.map((q) => q.json!.runtime)).toEqual(['cursor']);
  });
});
