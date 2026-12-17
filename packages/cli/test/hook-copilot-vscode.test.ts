/**
 * `governagents hook copilot-vscode`, and VS Code calls through `hook copilot-cli`, in process: the binary accepts the runtime and its 600 s plugin timeout; a VS Code Local harness payload through the Copilot
 * user file is told apart by the payload alone and sent to `/hooks/copilot-vscode`, signed with the config's
 * `copilot-vscode` agent when it names one (`runtimeAgents`), else the `copilot-cli` agent, else the file's own; that agent keeps its
 * own bundle, profile and offline log; the VS Code pieces of the hook's modules (the output field, the rewrite field per harness, the wait notice). The compiled binary's spawn tests are in `hook-spawn.test.ts`.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { CAPABILITIES, COPILOT_FORMAT_TIMEOUTSEC_FINDING, copilotVscodeHooks, vscodeCopilotFormatTimeoutCap } from '@governagents/connectors/hooks';
import { COPILOT_VSCODE_HOOK_INSTALL, renderHookCommand } from '@governagents/connectors';
import { configForRuntime, MAX_RUNTIME_AGENTS, parseHookConfig, type HookConfig } from '../src/hook/config';
import { answerDeadlineMs, HOOK_RUNTIMES, hookRuntimeFor, parseHookArgs, runHook, runtimeAgentFile, runtimeAgentPath, type HookDeps, type HookIo } from '../src/hook/main';
import { waitDeadlineMs } from '../src/hook/wait';
import { inputRewriteField, inputRewriteSupported } from '../src/hook/exec-lease';
import { minimisePostEvent, outputFieldOf } from '../src/hook/post-output';
import { composeWaitNotice } from '../src/hook/notify';
import { AGENT_ID, TENANT, decision, hookSandbox, json, startStub, testLocalProfile, type Stub } from './helpers/control-plane';

const LOCAL_PRE = { timestamp: '2026-10-17T09:00:00.000Z', cwd: '/home/dev/app', session_id: 'vscode-1', hook_event_name: 'PreToolUse', transcript_path: '/home/dev/.vscode/t.json', tool_name: 'doc_local_terminal', tool_input: { command: 'ls' }, tool_use_id: 'vscode_tool_1' };
const LOCAL_POST = { ...LOCAL_PRE, hook_event_name: 'PostToolUse', tool_response: 'README.md' };
const HOST_PRE = { hook_event_name: 'PreToolUse', session_id: 'host-1', timestamp: '2026-10-17T09:00:00.000Z', cwd: '/home/dev/app', tool_name: 'Bash', tool_input: { command: 'ls' } };
const CLI_PRE = { ...HOST_PRE, session_id: 'cli-1' };
const VSCODE_AGENT = 'agent-vscode-0001';
const ev = (p: unknown) => copilotVscodeHooks.toEvent(p)!;

describe('the runtime, its plugin entries and its deadline', () => {
  it('`hook copilot-vscode --timeout 600` is accepted; the plugin entries carry it with --installed-by vscode-plugin', () => {
    expect((HOOK_RUNTIMES as readonly string[]).includes('copilot-vscode')).toBe(true);
    expect(parseHookArgs(['copilot-vscode', '--timeout', '600'])).toEqual({ ok: true, runtime: 'copilot-vscode', timeoutSeconds: 600 });
    const managed = COPILOT_VSCODE_HOOK_INSTALL.managed!;
    for (const e of managed.events) expect(renderHookCommand(managed.command, e.timeoutSeconds, '/usr/local/lib/governagents/governagents')).toBe('/usr/bin/env -i /usr/local/lib/governagents/governagents hook copilot-vscode --timeout 600 --installed-by vscode-plugin');
    // `--installed-by` is the flag: the binary accepts the plugin's label (it only labels the heartbeat).
    expect(parseHookArgs(['copilot-vscode', '--timeout', '600', '--installed-by', 'vscode-plugin'])).toEqual({ ok: true, runtime: 'copilot-vscode', timeoutSeconds: 600, installedBy: 'vscode-plugin' });
    expect(waitDeadlineMs(600, null)).toBe(590_000);
    expect(answerDeadlineMs(600)).toBe(599_000);
  });
});

describe('telling VS Code from Copilot CLI by the payload', () => {
  it('a VS Code Local tool payload through hook copilot-cli or copilot-cloud-agent is VS Code\'s; Copilot CLI\'s and the Agent Host\'s stay copilot-cli', () => {
    expect(hookRuntimeFor('copilot-cli', LOCAL_PRE)).toBe('copilot-vscode');
    expect(hookRuntimeFor('copilot-cli', LOCAL_POST)).toBe('copilot-vscode');
    expect(hookRuntimeFor('copilot-cloud-agent', LOCAL_PRE)).toBe('copilot-vscode');
    // The Agent Host sends Copilot's payload: no field tells it from Copilot CLI, so it stays copilot-cli.
    expect(hookRuntimeFor('copilot-cli', HOST_PRE)).toBe('copilot-cli');
    expect(hookRuntimeFor('copilot-cli', { ...LOCAL_PRE, hook_event_name: 'SessionStart' })).toBe('copilot-cli');
    expect(hookRuntimeFor('copilot-vscode', HOST_PRE)).toBe('copilot-vscode');
  });
});

describe('runtimeAgents: the copilot-vscode agent when the config names one', () => {
  const account = { name: 'dev', uid: 501, home: '/home/dev' };
  const parse = (o: Record<string, unknown>, source: 'user' | 'managed' = 'user') => parseHookConfig(JSON.stringify({ version: 1, url: 'https://app.example.com', tenant: 'acme', pinnedHost: 'app.example.com', ...o }), { source, account, path: '/x/config.json', allowHttp: false });

  it('parses per-runtime agents in the user file and in the managed file\'s account entry', () => {
    const user = parse({ agentId: 'agent-cli', keyPath: '~/.governagents/agent.pem', runtimeAgents: { 'copilot-vscode': { agentId: VSCODE_AGENT, keyPath: '~/.governagents/agents/copilot-vscode.pem' } } });
    expect(user).toMatchObject({ ok: true, config: { agentId: 'agent-cli', runtimeAgents: { 'copilot-vscode': { agentId: VSCODE_AGENT, keyPath: '/home/dev/.governagents/agents/copilot-vscode.pem' } } } });
    const managed = parse({ agents: { dev: { agentId: 'agent-cli', keyPath: '/etc/governagents/keys/dev.pem', runtimeAgents: { 'copilot-vscode': { agentId: VSCODE_AGENT, keyPath: '/etc/governagents/keys/dev-vscode.pem' } } } } }, 'managed');
    expect(managed).toMatchObject({ ok: true, config: { runtimeAgents: { 'copilot-vscode': { agentId: VSCODE_AGENT, keyPath: '/etc/governagents/keys/dev-vscode.pem' } } } });
    expect(parse({ agentId: 'agent-cli', keyPath: '~/a.pem' })).toMatchObject({ ok: true });
    expect((parse({ agentId: 'agent-cli', keyPath: '~/a.pem' }) as { config: HookConfig }).config.runtimeAgents).toBeUndefined();
  });

  it('refuses an unknown runtime, a bad agent id, a relative key and too many entries: a broken file denies', () => {
    const base = { agentId: 'agent-cli', keyPath: '~/a.pem' };
    expect(parse({ ...base, runtimeAgents: { windsurf: { agentId: 'a', keyPath: '~/b.pem' } } })).toMatchObject({ ok: false, reason: expect.stringContaining('"windsurf" is not one') });
    expect(parse({ ...base, runtimeAgents: { 'copilot-vscode': { agentId: 'bad id!', keyPath: '~/b.pem' } } })).toMatchObject({ ok: false, reason: expect.stringContaining('runtimeAgents.copilot-vscode.agentId is required') });
    expect(parse({ ...base, runtimeAgents: { 'copilot-vscode': { agentId: 'a', keyPath: 'b.pem' } } })).toMatchObject({ ok: false, reason: expect.stringContaining('keyPath must be an absolute path') });
    expect(parse({ ...base, runtimeAgents: ['copilot-vscode'] })).toMatchObject({ ok: false });
    expect(parse({ ...base, runtimeAgents: { __proto__: { agentId: 'a', keyPath: '~/b.pem' } } })).toMatchObject({ ok: true });
    const many = Object.fromEntries(Array.from({ length: MAX_RUNTIME_AGENTS + 1 }, (_, i) => [`r${i}`, { agentId: 'a', keyPath: '~/b.pem' }]));
    expect(parse({ ...base, runtimeAgents: many })).toMatchObject({ ok: false, reason: expect.stringContaining('more than') });
  });

  it('configForRuntime signs as the runtime\'s agent, with its own state files; any other runtime keeps the file\'s agent', () => {
    const c = (parse({ agentId: 'agent-cli', keyPath: '~/a.pem', runtimeAgents: { 'copilot-vscode': { agentId: VSCODE_AGENT, keyPath: '~/v.pem' } } }) as { config: HookConfig }).config;
    expect(configForRuntime(c, 'copilot-vscode')).toMatchObject({ agentId: VSCODE_AGENT, keyPath: '/home/dev/v.pem', runtimeAgent: 'copilot-vscode' });
    expect(configForRuntime(c, 'copilot-cli')).toBe(c);
    expect(configForRuntime(c, 'constructor')).toBe(c);
    expect(runtimeAgentFile('bundle', { runtimeAgent: 'copilot-vscode' })).toBe('bundle.copilot-vscode');
    expect(runtimeAgentFile('bundle', {})).toBe('bundle');
    expect(runtimeAgentPath('/home/dev/.governagents/logs/hook.ndjson', { runtimeAgent: 'copilot-vscode' })).toBe('/home/dev/.governagents/logs/hook.copilot-vscode.ndjson');
    expect(runtimeAgentPath('/home/dev/.governagents/logs/hook.ndjson', {})).toBe('/home/dev/.governagents/logs/hook.ndjson');
  });

  it('With no copilot-vscode agent, a VS Code call signs as the invoked runtime\'s agent, then as copilot-cli\'s, and only then as the file\'s', () => {
    // 5.3: one agent per runtime; the file's own agent is Claude Code's, Copilot CLI's is a runtimeAgents entry.
    const c = (parse({ agentId: 'agent-claude', keyPath: '~/a.pem', runtimeAgents: { 'copilot-cli': { agentId: 'agent-copilot-cli', keyPath: '~/c.pem' } } }) as { config: HookConfig }).config;
    // `hook copilot-cli` (the Copilot user file, policy.d) carrying a VS Code Local payload.
    expect(configForRuntime(c, 'copilot-vscode', 'copilot-cli')).toMatchObject({ agentId: 'agent-copilot-cli', keyPath: '/home/dev/c.pem', runtimeAgent: 'copilot-cli' });
    // The `governagents mcp --runtime copilot-vscode` bridge has no invoked runtime: it falls back to copilot-cli's agent too.
    expect(configForRuntime(c, 'copilot-vscode')).toMatchObject({ agentId: 'agent-copilot-cli', runtimeAgent: 'copilot-cli' });
    // `hook copilot-cloud-agent` (the repository file) on a laptop with no cloud-agent entry: copilot-cli's agent.
    expect(configForRuntime(c, 'copilot-vscode', 'copilot-cloud-agent')).toMatchObject({ agentId: 'agent-copilot-cli', runtimeAgent: 'copilot-cli' });
    // A Copilot CLI call signs as its own agent; a runtime with no entry and no fallback keeps the file's.
    expect(configForRuntime(c, 'copilot-cli', 'copilot-cli')).toMatchObject({ agentId: 'agent-copilot-cli', runtimeAgent: 'copilot-cli' });
    expect(configForRuntime(c, 'claude-code', 'claude-code')).toBe(c);
    expect(configForRuntime(c, 'copilot-cloud-agent', 'copilot-cloud-agent')).toBe(c);
    // The runtime's own agent wins over the invoked one's.
    const both = (parse({ agentId: 'agent-claude', keyPath: '~/a.pem', runtimeAgents: { 'copilot-cli': { agentId: 'agent-copilot-cli', keyPath: '~/c.pem' }, 'copilot-vscode': { agentId: VSCODE_AGENT, keyPath: '~/v.pem' } } }) as { config: HookConfig }).config;
    expect(configForRuntime(both, 'copilot-vscode', 'copilot-cli')).toMatchObject({ agentId: VSCODE_AGENT, runtimeAgent: 'copilot-vscode' });
    // An invoked runtime's entry comes before the fallback's.
    const cloud = (parse({ agentId: 'agent-claude', keyPath: '~/a.pem', runtimeAgents: { 'copilot-cli': { agentId: 'agent-copilot-cli', keyPath: '~/c.pem' }, 'copilot-cloud-agent': { agentId: 'agent-cloud', keyPath: '~/k.pem' } } }) as { config: HookConfig }).config;
    expect(configForRuntime(cloud, 'copilot-vscode', 'copilot-cloud-agent')).toMatchObject({ agentId: 'agent-cloud', runtimeAgent: 'copilot-cloud-agent' });
  });
});

describe('a VS Code call through hook copilot-cli, end to end in process', () => {
  const sandbox = hookSandbox();
  let stub: Stub | null = null;
  afterEach(() => { stub?.stop(); stub = null; });

  function io(stdin: string): HookIo {
    const started = performance.now();
    return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
  }
  const allowStub = () => startStub(() => json(decision({ outcome: 'allow' })), { publicKey: sandbox.publicKey, localProfile: (req) => json(testLocalProfile(TENANT, { agentId: req.headers.get('x-swayantra-agent') })) });
  const deps = (url: string, fields: Partial<HookConfig>, seen: Array<string | undefined>): Partial<HookDeps> => ({
    loadConfig: () => ({ ok: true, config: sandbox.config(url, fields) }),
    readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
    notifier: { notify: () => {} },
    pin: null,
    bundleStore: (config) => { seen.push(config.runtimeAgent); return null; },
  });

  it('with a copilot-vscode agent: POST /hooks/copilot-vscode signed as that agent, its own state; a Copilot CLI call keeps the file\'s agent', async () => {
    stub = allowStub();
    const seen: Array<string | undefined> = [];
    const fields = { runtimeAgents: { 'copilot-vscode': { agentId: VSCODE_AGENT, keyPath: sandbox.keyPath } } };
    const vs = await runHook(['copilot-cli', '--timeout', '30'], io(JSON.stringify(LOCAL_PRE)), deps(stub.url, fields, seen));
    expect([vs.exitCode, vs.stdout]).toEqual([0, '']);
    const cli = await runHook(['copilot-cli', '--timeout', '30'], io(JSON.stringify(CLI_PRE)), deps(stub.url, fields, seen));
    expect([cli.exitCode, cli.stdout]).toEqual([0, '']);
    const posts = stub.requests.filter((r) => r.method === 'POST');
    expect(posts.map((p) => [p.path, p.headers.get('x-swayantra-agent'), p.signed])).toEqual([[`/t/${TENANT}/hooks/copilot-vscode`, VSCODE_AGENT, true], [`/t/${TENANT}/hooks/copilot-cli`, AGENT_ID, true]]);
    // The tool_use_id that tells the harness apart is sent; the transcript path never is.
    expect(posts[0]!.json).toMatchObject({ tool_use_id: 'vscode_tool_1', hook_event_name: 'PreToolUse' });
    expect(posts[0]!.json).not.toHaveProperty('transcript_path');
    expect(seen).toEqual(['copilot-vscode', undefined]);
  }, 30_000);

  it('without one: the VS Code call goes to /hooks/copilot-vscode signed with the file\'s (Copilot CLI\'s) agent; a deny is VS Code\'s own', async () => {
    stub = startStub(() => json(decision({ outcome: 'deny', reason: 'denied online (vscode)' })), { publicKey: sandbox.publicKey });
    const r = await runHook(['copilot-cli', '--timeout', '30'], io(JSON.stringify(LOCAL_PRE)), deps(stub.url, {}, []));
    expect(r.exitCode).toBe(2);
    expect(JSON.parse(r.stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: 'denied online (vscode)' } });
    expect(stub.requests.filter((q) => q.method === 'POST').map((p) => [p.path, p.headers.get('x-swayantra-agent')])).toEqual([[`/t/${TENANT}/hooks/copilot-vscode`, AGENT_ID]]);
  }, 30_000);

  it('With only a copilot-cli runtime agent (the file\'s own is another runtime\'s), a Local payload through hook copilot-cli is signed as the copilot-cli agent', async () => {
    stub = allowStub();
    const seen: Array<string | undefined> = [];
    const COPILOT_CLI_AGENT = 'agent-copilot-cli-0001';
    const fields = { runtimeAgents: { 'copilot-cli': { agentId: COPILOT_CLI_AGENT, keyPath: sandbox.keyPath } } };
    const vs = await runHook(['copilot-cli', '--timeout', '30'], io(JSON.stringify(LOCAL_PRE)), deps(stub.url, fields, seen));
    expect([vs.exitCode, vs.stdout]).toEqual([0, '']);
    const cli = await runHook(['copilot-cli', '--timeout', '30'], io(JSON.stringify(CLI_PRE)), deps(stub.url, fields, seen));
    expect([cli.exitCode, cli.stdout]).toEqual([0, '']);
    const posts = stub.requests.filter((r) => r.method === 'POST');
    // The route is VS Code's; the signer is Copilot CLI's agent, never the file's default (AGENT_ID); its state files are copilot-cli's.
    expect(posts.map((p) => [p.path, p.headers.get('x-swayantra-agent'), p.signed])).toEqual([[`/t/${TENANT}/hooks/copilot-vscode`, COPILOT_CLI_AGENT, true], [`/t/${TENANT}/hooks/copilot-cli`, COPILOT_CLI_AGENT, true]]);
    expect(seen).toEqual(['copilot-cli', 'copilot-cli']);
  }, 30_000);
});

describe('The wait for a VS Code payload through a Copilot-format file ends before VS Code\'s own timeout', () => {
  const sandbox = hookSandbox();
  let stub: Stub | null = null;
  afterEach(() => { stub?.stop(); stub = null; });
  const APPROVAL = '2d3e4f5a-6b7c-4d8e-9f0a-1b2c3d4e5f6a';
  const approvalStatus = (status: 'pending' | 'approved') => ({ id: APPROVAL, status, votes: status === 'approved' ? 1 : 0, votesRequired: 1, expiresAt: new Date(Date.now() + 3_600_000).toISOString(), approvedValidUntil: status === 'approved' ? new Date(Date.now() + 900_000).toISOString() : null, consumed: false, channelsNotified: ['slack'], consumedByAttempt: null });
  /** Gates the first POST for the tenant's 590 s; the approval lands `approveAfterMs` after the stub starts; the approved re-POST is allowed. */
  function gatingStub(runtime: string, approveAfterMs: number): Stub {
    const started = performance.now();
    return startStub((req) => {
      if (req.method === 'POST' && req.path === `/t/${TENANT}/hooks/${runtime}`) {
        return json(req.json?.swayantra_approval_id ? decision({ outcome: 'allow', approvalId: APPROVAL }) : decision({ outcome: 'wait', approvalId: APPROVAL, reason: 'approval required (gate)', channels: ['slack'], expiresAt: new Date(Date.now() + 3_600_000).toISOString(), hookWaitSeconds: 590 }));
      }
      if (req.method === 'GET' && req.path.startsWith(`/t/${TENANT}/agent/approvals/`)) return json(approvalStatus(performance.now() - started >= approveAfterMs ? 'approved' : 'pending'));
      return json({ error: 'not-found' }, 404);
    }, { publicKey: sandbox.publicKey, localProfile: (req) => json(testLocalProfile(TENANT, { agentId: req.headers.get('x-swayantra-agent') })) });
  }
  /** The committed record, with the Local harness's default timeout observed as 12 s: the capped wait ends at 2 s. */
  function record(local: number, timeoutSecHonoured?: 'yes' | 'no'): typeof CAPABILITIES {
    const r = structuredClone(CAPABILITIES);
    for (const v of Object.values(r.runtimes['copilot-vscode']!.versions)) {
      v.vscode!.harnesses.local.hookTimeout.defaultSeconds = { value: local, os: 'linux', date: '2026-10-17', measuredBy: 'test' };
      if (timeoutSecHonoured) v.findings![COPILOT_FORMAT_TIMEOUTSEC_FINDING] = { question: 'q', answer: timeoutSecHonoured, os: 'linux', date: '2026-10-17', measuredBy: 'test', evidence: 'test' };
    }
    return r;
  }
  function io(stdin: string) {
    const started = performance.now();
    const t: HookIo = { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const h = setTimeout(fn, ms); return () => clearTimeout(h); } };
    return { io: t, elapsed: () => performance.now() - started };
  }
  const deps = (url: string, capabilities: typeof CAPABILITIES): Partial<HookDeps> => ({
    loadConfig: () => ({ ok: true, config: sandbox.config(url, {}) }),
    readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
    notifier: { notify: () => {} },
    pin: null,
    capabilities,
  });

  it('the committed record caps it at VS Code\'s documented 30 s; a record that observes timeoutSec honoured on every version lifts it', () => {
    expect(vscodeCopilotFormatTimeoutCap()).toBe(30);
    expect(waitDeadlineMs(vscodeCopilotFormatTimeoutCap()!, 590)).toBe(20_000);
    expect(vscodeCopilotFormatTimeoutCap(record(12))).toBe(12);
    expect(vscodeCopilotFormatTimeoutCap(record(30, 'no'))).toBe(30);
    expect(vscodeCopilotFormatTimeoutCap(record(30, 'yes'))).toBeNull();
  });

  it('through hook copilot-cli (the Copilot user file, timeoutSec 600) a gated VS Code Local call is denied with the pending line once the capped wait ends', async () => {
    stub = gatingStub('copilot-vscode', 4_000);
    const t = io(JSON.stringify(LOCAL_PRE));
    const r = await runHook(['copilot-cli', '--timeout', '600'], t.io, deps(stub.url, record(12)));
    expect(r.exitCode).toBe(2);
    expect(r.reason).toContain(APPROVAL);
    expect(JSON.parse(r.stdout)).toMatchObject({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny' } });
    // 12 s observed: the wait ends at 2 s, long before the approval at 4 s and the 590 s the file's timeoutSec allows.
    expect(t.elapsed()).toBeLessThan(3_900);
    // A Copilot CLI payload through the same file is not capped (Copilot CLI honours timeoutSec): it waits for the approval.
    stub.stop();
    stub = gatingStub('copilot-cli', 2_500);
    const cli = await runHook(['copilot-cli', '--timeout', '600'], io(JSON.stringify(CLI_PRE)).io, deps(stub.url, record(12)));
    expect([cli.exitCode, cli.stdout]).toEqual([0, '']);
  }, 30_000);

  it('the 5.10 plugin\'s entries (hook copilot-vscode, VS Code\'s own timeout key) are not capped, and neither is a file once timeoutSec is recorded as honoured', async () => {
    stub = gatingStub('copilot-vscode', 2_500);
    const plugin = await runHook(['copilot-vscode', '--timeout', '600'], io(JSON.stringify(LOCAL_PRE)).io, deps(stub.url, record(12)));
    expect([plugin.exitCode, plugin.stdout]).toEqual([0, '']);
    stub.stop();
    stub = gatingStub('copilot-vscode', 2_500);
    const honoured = await runHook(['copilot-cli', '--timeout', '600'], io(JSON.stringify(LOCAL_PRE)).io, deps(stub.url, record(12, 'yes')));
    expect([honoured.exitCode, honoured.stdout]).toEqual([0, '']);
  }, 30_000);
});

describe('the VS Code pieces of the hook\'s modules', () => {
  it('scrubs the Local harness\'s PostToolUse tool_response into the summary (VS Code documents no rewrite of it)', () => {
    expect(outputFieldOf(LOCAL_POST, ev(LOCAL_POST))).toEqual({ key: 'tool_response', encoding: 'text' });
    const m = minimisePostEvent(LOCAL_POST, ev(LOCAL_POST), null);
    expect(m.ok).toBe(true);
    if (!m.ok) return;
    expect(m.payload).not.toHaveProperty('tool_response');
    expect(m.payload.swayantra_output).toMatchObject({ v: 1 });
  });

  it('the input rewrite field is updatedInput on the Local harness and modifiedArgs on the Agent Host; neither is recorded as working', () => {
    expect(inputRewriteField({ ...ev(LOCAL_PRE), family: 'shell' })).toBe('updatedInput');
    expect(inputRewriteField(ev(HOST_PRE))).toBe('modifiedArgs');
    expect(inputRewriteSupported({ ...ev(LOCAL_PRE), family: 'shell' }, CAPABILITIES)).toBe(false);
    expect(inputRewriteSupported(ev(HOST_PRE), CAPABILITIES)).toBe(false);
    // An unknown Local tool is no shell call: no rewrite field at all.
    expect(inputRewriteField(ev(LOCAL_PRE))).toBeNull();
  });

  it('the wait notice names VS Code agent mode', () => {
    expect(composeWaitNotice({ runtime: 'copilot-vscode', toolName: 'doc_local_terminal', approvalId: 'apr-1', channels: ['slack'], votesRequired: 1, waitSeconds: 590 }).message.startsWith('VS Code agent mode is waiting for approval')).toBe(true);
  });
});
