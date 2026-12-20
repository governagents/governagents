/**
 * What the hook prints for a frozen agent, in process (`runHook` with the real transport)
 * against a stub control plane.
 *
 *   - a deny with `stopAgent` ends Claude Code's turn; for Codex and Cursor it stays the ordinary refusal;
 *   - the freeze cancelled the signing key, so the server answers 401 `agent-frozen`: the hook refuses with that
 *     sentence and ends Claude Code's turn, whether the profile or the decision was asked for first;
 *   - any other 401 keeps the sentence it always had and ends nothing;
 *   - `stopAgent` counts only as `true` on a deny.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { runHook, type HookDeps, type HookIo } from '../src/hook/main';
import { RUN_REPORT_ENV_NAMES } from '../src/hook/run-report';
import { parseHookDecision } from '../src/hook/transport';
import { TENANT, decision, hookSandbox, json, startStub, type Stub, type StubHandler } from './helpers/control-plane';
import { CURSOR_SHELL, PRE_TOOL_USE } from './helpers/hook';

const sandbox = hookSandbox();
const REASON = 'kill switch (agent): this agent is frozen';
const FROZEN = { error: 'agent-frozen', message: 'this agent is frozen, so its actions are refused' };
let stub: Stub | null = null;
afterEach(() => { stub?.stop(); stub = null; });

async function hook(runtime: string, payload: unknown, handler: StubHandler, localProfile?: StubHandler) {
  stub = startStub(handler, { publicKey: sandbox.publicKey, ...(localProfile ? { localProfile } : {}) });
  const url = stub.url;
  const started = performance.now();
  const io: HookIo = { readStdin: async () => JSON.stringify(payload), write: async () => undefined, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); }, status: () => undefined };
  const deps: Partial<HookDeps> = {
    recordSession: async () => {},
    loadConfig: () => ({ ok: true, config: sandbox.config(url, { source: 'user' }) }),
    readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
    notifier: { notify: () => undefined },
    pin: { origin: new URL(url).origin, tenant: TENANT },
    hookEnv: Object.fromEntries(Object.entries(process.env).filter(([k]) => !(RUN_REPORT_ENV_NAMES as readonly string[]).includes(k))),
  };
  return runHook([runtime, '--timeout', '60'], io, deps);
}
const CODEX = { session_id: 'c1', transcript_path: null, cwd: '/w', model: 'm', turn_id: 't1', permission_mode: 'default', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_use_id: 'call_1', tool_input: { command: 'ls' } };
const deny = (extra: Record<string, unknown> = {}) => () => json(decision({ outcome: 'deny', reason: REASON, ...extra }));

describe('a frozen agent whose key still works', () => {
  it('Claude Code: the refusal and the end of the turn', async () => {
    const out = await hook('claude-code', PRE_TOOL_USE, deny({ stopAgent: true }));
    expect(JSON.parse(out.stdout)).toMatchObject({ continue: false, hookSpecificOutput: { permissionDecision: 'deny' } });
    expect((JSON.parse(out.stdout) as { stopReason: string }).stopReason).toContain('frozen');
    expect(out.exitCode).toBe(2);
  });
  it('a plain stop refuses and does not end the turn', async () => {
    const out = await hook('claude-code', PRE_TOOL_USE, deny());
    expect(JSON.parse(out.stdout)).toMatchObject({ hookSpecificOutput: { permissionDecision: 'deny' } });
    expect(out.stdout).not.toContain('"continue"');
  });
  it('Codex and Cursor: the ordinary refusal', async () => {
    for (const [runtime, payload] of [['codex', CODEX], ['cursor', CURSOR_SHELL]] as const) {
      const out = await hook(runtime, payload, deny({ stopAgent: true }));
      expect(out.stdout).not.toContain('"continue"');
      expect(out.stdout).not.toContain('stopReason');
      expect(`${out.stdout}${out.stderr}`).toContain(REASON);
      stub?.stop();
    }
  });
});

describe('a frozen agent whose signing key was cancelled (401 agent-frozen)', () => {
  it('Claude Code: the refusal says frozen and ends the turn, from the decision and from the profile', async () => {
    const onPost = await hook('claude-code', PRE_TOOL_USE, () => json(FROZEN, 401));
    stub?.stop();
    const onProfile = await hook('claude-code', PRE_TOOL_USE, () => json(FROZEN, 401), () => json(FROZEN, 401));
    for (const out of [onPost, onProfile]) {
      const printed = JSON.parse(out.stdout) as { continue: boolean; stopReason: string; hookSpecificOutput: { permissionDecision: string } };
      expect(printed.continue).toBe(false);
      expect(printed.stopReason).toContain('Govern Agents: this agent is frozen');
      expect(printed.hookSpecificOutput.permissionDecision).toBe('deny');
      expect(out.exitCode).toBe(2);
    }
  });
  it('Codex: refused with the same sentence, and nothing Codex would fail open on', async () => {
    const out = await hook('codex', CODEX, () => json(FROZEN, 401));
    expect(`${out.stdout}${out.stderr}`).toContain('this agent is frozen');
    expect(out.stdout).not.toContain('"continue"');
  });
  it('any other 401 keeps its sentence and ends nothing', async () => {
    const out = await hook('claude-code', PRE_TOOL_USE, () => json({ error: 'unauthorized', message: 'signature rejected' }, 401));
    expect(out.stdout).toContain('the control plane answered HTTP 401');
    expect(out.stdout).not.toContain('"continue"');
  });
});

it('stopAgent is read only as true on a deny', () => {
  const read = (fields: Record<string, unknown>) => parseHookDecision(decision(fields))?.stopAgent;
  expect(read({ outcome: 'deny', reason: REASON, stopAgent: true })).toBe(true);
  expect(read({ outcome: 'deny', reason: REASON, stopAgent: 'yes' })).toBeUndefined();
  expect(read({ outcome: 'allow', reason: 'ok', stopAgent: true })).toBeUndefined();
});
