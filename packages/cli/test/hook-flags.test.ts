/**
 * `governagents hook … --installed-by <label>` (`../src/hook/main.ts` and `../src/hook/heartbeat.ts`):
 *
 *   - the flag accepts only `vscode-plugin` and `copilot-policy-d` (the connector data's `INSTALLED_BY_LABELS`), in
 *     either form, once; any other value, a missing value or the flag twice denies, as any bad hook argument does;
 *   - the decision is the same with and without it: the same answer, and the same request to the control plane;
 *   - the SessionStart heartbeat carries `installedBy` (only when the command has the flag) and `payloadRuntime` (the
 *     runtime the payload detection resolved), and no other new key.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { INSTALLED_BY_LABELS } from '@governagents/connectors';
import { parseHookArgs, runHook, type HookDeps, type HookIo } from '../src/hook/main';
import { HOOK_INSTALLED_BY, heartbeatBody } from '../src/hook/heartbeat';
import { buildInfo } from '../src/version';
import { decision, hookSandbox, json, startStub, testLocalProfile, TENANT, type Stub } from './helpers/control-plane';

const sandbox = hookSandbox();
let stub: Stub | null = null;
afterEach(() => { stub?.stop(); stub = null; });

function io(stdin: string): HookIo {
  const started = performance.now();
  return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
}
const deps = (url: string): Partial<HookDeps> => ({
  loadConfig: () => ({ ok: true, config: sandbox.config(url) }),
  readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
  notifier: { notify: () => {} },
  pin: null,
  bundleStore: () => null,
});

describe('--installed-by', () => {
  it('is the connector data\'s list of labels', () => {
    expect([...HOOK_INSTALLED_BY]).toEqual([...INSTALLED_BY_LABELS]);
  });

  it('accepts only vscode-plugin and copilot-policy-d, in either form, after or before the timeout', () => {
    expect(parseHookArgs(['copilot-vscode', '--timeout', '600', '--installed-by', 'vscode-plugin'])).toEqual({ ok: true, runtime: 'copilot-vscode', timeoutSeconds: 600, installedBy: 'vscode-plugin' });
    expect(parseHookArgs(['copilot-cli', '--installed-by=copilot-policy-d', '--timeout=600'])).toEqual({ ok: true, runtime: 'copilot-cli', timeoutSeconds: 600, installedBy: 'copilot-policy-d' });
    // Without the flag the result is unchanged (no installedBy key).
    expect(parseHookArgs(['copilot-vscode', '--timeout', '600'])).toEqual({ ok: true, runtime: 'copilot-vscode', timeoutSeconds: 600 });
  });

  const refused: Array<[string[], string | RegExp]> = [
    [['copilot-vscode', '--timeout', '600', '--installed-by', 'vscode'], 'governagents hook: --installed-by must be vscode-plugin or copilot-policy-d, not "vscode"'],
    [['copilot-vscode', '--timeout', '600', '--installed-by', 'VSCODE-PLUGIN'], /not "VSCODE-PLUGIN"$/],
    [['copilot-vscode', '--timeout', '600', '--installed-by='], /not ""$/],
    [['copilot-vscode', '--timeout', '600', '--installed-by'], 'governagents hook: --installed-by needs a label (vscode-plugin or copilot-policy-d)'],
    [['copilot-vscode', '--installed-by', '--timeout', '600'], 'governagents hook: --installed-by needs a label (vscode-plugin or copilot-policy-d)'],
    [['copilot-vscode', '--timeout', '600', '--installed-by', 'vscode-plugin', '--installed-by', 'vscode-plugin'], 'governagents hook: --installed-by is given more than once'],
    [['copilot-vscode', '--timeout', '600', '--installed-by', 'vscode-plugin\n'], /not "vscode-plugin\\n"$/],
  ];
  for (const [args, reason] of refused) {
    it(`refuses ${JSON.stringify(args.slice(3)).slice(0, 60)}`, () => {
      const r = parseHookArgs(args);
      expect(r).toMatchObject({ ok: false, runtime: 'copilot-vscode' });
      if (r.ok) return;
      if (typeof reason === 'string') expect(r.reason).toBe(reason);
      else expect(r.reason).toMatch(reason);
    });
  }

  it('a refused label denies the call before anything is sent', async () => {
    stub = startStub(() => json(decision({ outcome: 'allow' })), { publicKey: sandbox.publicKey });
    const r = await runHook(['claude-code', '--timeout', '30', '--installed-by', 'someone'], io(JSON.stringify(PRE)), deps(stub.url));
    expect(r.exitCode).toBe(2);
    expect(r.reason).toContain('--installed-by must be');
    expect(stub.requests).toHaveLength(0);
  });
});

const PRE = { session_id: 'sess-flags', transcript_path: '/home/dev/.claude/projects/x.jsonl', cwd: '/home/dev/app', permission_mode: 'default', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'git status' }, tool_use_id: 'toolu_flags' };

describe('the decision is the same with and without --installed-by', () => {
  for (const outcome of ['allow', 'deny'] as const) {
    it(`${outcome}: the same answer and the same request`, async () => {
      stub = startStub(() => json(decision({ outcome, reason: outcome === 'deny' ? 'denied by policy (flags)' : 'allowed by policy' })), { publicKey: sandbox.publicKey, localProfile: (req) => json(testLocalProfile(TENANT, { agentId: req.headers.get('x-swayantra-agent') })) });
      const plain = await runHook(['claude-code', '--timeout', '30'], io(JSON.stringify(PRE)), deps(stub.url));
      const labelled = await runHook(['claude-code', '--timeout', '30', '--installed-by', 'vscode-plugin'], io(JSON.stringify(PRE)), deps(stub.url));
      expect([labelled.exitCode, labelled.stdout, labelled.stderr]).toEqual([plain.exitCode, plain.stdout, plain.stderr]);
      expect(plain.exitCode).toBe(outcome === 'deny' ? 2 : 0);
      const posts = stub.requests.filter((q) => q.method === 'POST' && q.path === `/t/${TENANT}/hooks/claude-code`);
      expect(posts).toHaveLength(2);
      // The label is never sent with a decision request: the bodies carry the same keys and the same payload.
      expect(Object.keys(posts[1]!.json!).sort()).toEqual(Object.keys(posts[0]!.json!).sort());
      expect(posts[1]!.body).not.toContain('installed');
      expect(posts[1]!.json).toMatchObject({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: posts[0]!.json!.tool_input });
    }, 30_000);
  }
});

describe('the heartbeat labels', () => {
  const VSCODE_START = { timestamp: '2026-10-19T09:00:00.000Z', cwd: '/home/dev/app', session_id: 'vscode-start-1', hook_event_name: 'SessionStart', transcript_path: '/home/dev/.vscode/t.json', source: 'new' };
  const COPILOT_START = { hook_event_name: 'SessionStart', session_id: 'cli-start-1', timestamp: '2026-10-19T09:00:00.000Z', cwd: '/home/dev/app', source: 'startup' };
  const beat = () => stub!.requests.filter((q) => q.path === `/t/${TENANT}/agent/heartbeat`).map((q) => q.json!);

  it('heartbeatBody adds the labels only when given', () => {
    expect(heartbeatBody('copilot-vscode', { source: 'managed' }, '9.9.9', { installedBy: 'vscode-plugin', payloadRuntime: 'copilot-vscode' })).toEqual({ runtime: 'copilot-vscode', event: 'SessionStart', hookVersion: '9.9.9', installMode: 'managed', installedBy: 'vscode-plugin', payloadRuntime: 'copilot-vscode' });
    expect(heartbeatBody('codex', { source: 'user' }, '9.9.9', { installedBy: null, payloadRuntime: null })).toEqual({ runtime: 'codex', event: 'SessionStart', hookVersion: '9.9.9', installMode: 'user' });
  });

  it('the plugin\'s entry: installedBy vscode-plugin and payloadRuntime copilot-vscode, and no other new key', async () => {
    stub = startStub(() => json({ recorded: true, changed: true }), { publicKey: sandbox.publicKey });
    const r = await runHook(['copilot-vscode', '--timeout', '600', '--installed-by', 'vscode-plugin'], io(JSON.stringify(VSCODE_START)), deps(stub.url));
    expect(r.exitCode).toBe(0);
    expect(beat()).toEqual([{ runtime: 'copilot-vscode', event: 'SessionStart', hookVersion: buildInfo().version, installMode: 'user', installedBy: 'vscode-plugin', payloadRuntime: 'copilot-vscode' }]);
    for (const leaked of ['vscode-start-1', '/home/dev', 't.json']) expect(JSON.stringify(beat())).not.toContain(leaked);
  });

  it('a policy.d entry: installedBy copilot-policy-d, payloadRuntime from the payload detection', async () => {
    stub = startStub(() => json({ recorded: true, changed: true }), { publicKey: sandbox.publicKey });
    await runHook(['copilot-cli', '--timeout', '600', '--installed-by', 'copilot-policy-d'], io(JSON.stringify(COPILOT_START)), deps(stub.url));
    expect(beat()).toEqual([{ runtime: 'copilot-cli', event: 'SessionStart', hookVersion: buildInfo().version, installMode: 'user', installedBy: 'copilot-policy-d', payloadRuntime: 'copilot-cli' }]);
  });

  it('without the flag: payloadRuntime only', async () => {
    stub = startStub(() => json({ recorded: true, changed: false }), { publicKey: sandbox.publicKey });
    await runHook(['copilot-vscode', '--timeout', '600'], io(JSON.stringify(VSCODE_START)), deps(stub.url));
    expect(beat()).toEqual([{ runtime: 'copilot-vscode', event: 'SessionStart', hookVersion: buildInfo().version, installMode: 'user', payloadRuntime: 'copilot-vscode' }]);
  });
});
