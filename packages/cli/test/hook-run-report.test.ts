/**
 * What the hook says about how its run was started (`../src/hook/run-report.ts`):
 *
 *   - `--run-label` accepts the fixed labels, in either form; one that does not read is ignored with a note on stderr
 *     and never denies (a label never stops a call);
 *   - `runReportFor` reads only the named variables, sends only a fixed vocabulary (never a value, a token or a login),
 *     and does not take a coding agent's own CI flag (`CODEX_CI`, `CURSOR_AGENT`) for CI;
 *   - the decision is the same with and without a label, and the label goes in the signed body's `swayantra_run`;
 *   - `--run-env` (`governagents init --run-info`): the shell expands only the listed names, a URL,
 *     path or id never leaves the shell (`${NAME:+1}`), whatever does not read is dropped, and it never denies.
 */
import { afterEach, describe, expect, it } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { parseHookArgs, runHook, type HookDeps, type HookIo } from '../src/hook/main';
import { HOOK_RUN_LABELS, hasRunEnvWords, parseRunEnvWord, RUN_ENV_PASS, RUN_REPORT_ENV_NAMES, runEnvWords, runReportFor, withRunReport, WIRE_RUN_FIELD } from '../src/hook/run-report';
import { decision, hookSandbox, json, startStub, testLocalProfile, TENANT, type Stub } from './helpers/control-plane';

describe('--run-label', () => {
  it('is the server\'s list of labels (`RUN_LABELS` in packages/tenant/src/unattended-runs.ts; the CLI cannot import it)', () => {
    expect([...HOOK_RUN_LABELS]).toEqual(['person', 'schedule', 'message', 'ci', 'cloud']);
  });

  it('accepts a label in either form, beside the other flags', () => {
    expect(parseHookArgs(['claude-code', '--timeout', '30', '--run-label', 'schedule'])).toEqual({ ok: true, runtime: 'claude-code', timeoutSeconds: 30, runLabel: 'schedule' });
    expect(parseHookArgs(['codex', '--run-label=ci', '--timeout=30', '--installed-by', 'vscode-plugin'])).toEqual({ ok: true, runtime: 'codex', timeoutSeconds: 30, installedBy: 'vscode-plugin', runLabel: 'ci' });
    expect(parseHookArgs(['claude-code', '--timeout', '30'])).toEqual({ ok: true, runtime: 'claude-code', timeoutSeconds: 30 });
  });

  const ignored: Array<[string[], string, string | undefined]> = [
    [['claude-code', '--timeout', '30', '--run-label', 'nightly'], 'governagents hook: ignored --run-label "nightly" (it must be one of person, schedule, message, ci, cloud)', undefined],
    [['claude-code', '--timeout', '30', '--run-label'], 'governagents hook: ignored --run-label without a label (person, schedule, message, ci, cloud)', undefined],
    [['claude-code', '--run-label', '--timeout', '30'], 'governagents hook: ignored --run-label without a label (person, schedule, message, ci, cloud)', undefined],
    [['claude-code', '--timeout', '30', '--run-label', 'ci', '--run-label', 'person'], 'governagents hook: ignored a second --run-label', 'ci'],
    [['claude-code', '--timeout', '30', '--run-label=CI\n'], 'governagents hook: ignored --run-label "CI\\n" (it must be one of person, schedule, message, ci, cloud)', undefined],
  ];
  for (const [args, note, kept] of ignored) {
    it(`ignores ${JSON.stringify(args.slice(1)).slice(0, 70)} with a note, never a deny`, () => {
      const r = parseHookArgs(args);
      expect(r).toEqual({ ok: true, runtime: 'claude-code', timeoutSeconds: 30, ...(kept ? { runLabel: kept } : {}), runLabelNote: note });
    });
  }
});

describe('runReportFor', () => {
  it('is null with nothing to say (the documented env -i registration sees no variables)', () => {
    expect(runReportFor({}, null)).toBeNull();
    expect(runReportFor({ HOME: '/home/dev', PATH: '/usr/bin' }, undefined)).toBeNull();
  });

  it('reads the runtime\'s own variables as a fixed vocabulary', () => {
    expect(runReportFor({ CLAUDE_CODE_ENTRYPOINT: 'sdk-py' }, null)).toEqual({ entrypoint: 'sdk-py' });
    expect(runReportFor({ CLAUDE_CODE_ENTRYPOINT: 'remote', CLAUDE_CODE_REMOTE: 'true' }, 'cloud')).toEqual({ label: 'cloud', entrypoint: 'remote', remote: true });
    expect(runReportFor({ CLAUDE_CODE_ENTRYPOINT: 'my-wrapper' }, null)).toBeNull();
    expect(runReportFor({ COPILOT_AGENT_PROMPT: 'fix the bug in…' }, null)).toEqual({ copilotAgent: true });
    expect(runReportFor({ CODEX_INTERNAL_ORIGINATOR_OVERRIDE: 'codex_github_action' }, null)).toEqual({ codexAction: true });
    expect(runReportFor({ DEVIN_PROJECT_DIR: '/home/ubuntu/repo' }, null)).toEqual({ devin: true });
  });

  it('names the CI system and its trigger word, and nothing else from it', () => {
    expect(runReportFor({ GITHUB_ACTIONS: 'true', GITHUB_EVENT_NAME: 'schedule', GITHUB_ACTOR: 'octocat', GITHUB_TOKEN: 'ghs_x' }, null)).toEqual({ ci: 'github', ciEvent: 'schedule' });
    expect(runReportFor({ GITLAB_CI: 'true', CI_PIPELINE_SOURCE: 'chat' }, null)).toEqual({ ci: 'gitlab', ciEvent: 'chat' });
    expect(runReportFor({ BUILDKITE: 'true', BUILDKITE_SOURCE: 'Not A Word!' }, null)).toEqual({ ci: 'buildkite' });
    expect(runReportFor({ CIRCLECI: 'true' }, null)).toEqual({ ci: 'circleci' });
    expect(runReportFor({ JENKINS_URL: 'https://ci.example', BUILD_ID: '42' }, null)).toEqual({ ci: 'jenkins' });
    expect(runReportFor({ CI: 'true' }, null)).toEqual({ ci: 'other' });
    // A coding agent's own CI flag for its shells is not CI.
    expect(runReportFor({ CI: '1', CODEX_CI: '1' }, null)).toBeNull();
    expect(runReportFor({ CI: 'true', CURSOR_AGENT: '1' }, null)).toBeNull();
  });

  it('never sends a value, a token or a login', () => {
    const env = { GITHUB_ACTIONS: 'true', GITHUB_EVENT_NAME: 'issue_comment', GITHUB_ACTOR: 'octocat', GITHUB_TOKEN: 'ghs_secret', COPILOT_AGENT_PROMPT: 'the prompt', GITHUB_COPILOT_GIT_TOKEN: 'ghu_secret', CLAUDE_CODE_ENTRYPOINT: 'claude-code-github-action' };
    const report = runReportFor(env, 'message')!;
    const text = JSON.stringify(report);
    for (const leaked of ['octocat', 'ghs_secret', 'ghu_secret', 'the prompt']) expect(text).not.toContain(leaked);
    expect(report).toEqual({ label: 'message', entrypoint: 'claude-code-github-action', copilotAgent: true, ci: 'github', ciEvent: 'issue_comment' });
  });

  it('reads only the names it lists (the ones the doc tells admins to pass after env -i)', () => {
    const read = new Set<string>();
    const env = new Proxy({ CI: 'true', GITHUB_ACTIONS: 'true', GITHUB_EVENT_NAME: 'push' } as Record<string, string>, { get: (t, k) => { if (typeof k === 'string') read.add(k); return t[k as string]; } });
    runReportFor(env, null);
    runReportFor(new Proxy({} as Record<string, string>, { get: (t, k) => { if (typeof k === 'string') read.add(k); return t[k as string]; } }), 'ci');
    expect([...read].filter((k) => !(RUN_REPORT_ENV_NAMES as readonly string[]).includes(k))).toEqual([]);
  });

  it('withRunReport adds the field only when there is a report', () => {
    expect(withRunReport({ a: 1 }, null)).toEqual({ a: 1 });
    expect(withRunReport({ a: 1 }, { label: 'ci' })).toEqual({ a: 1, [WIRE_RUN_FIELD]: { label: 'ci' } });
  });
});

describe('--run-env (governagents init --run-info)', () => {
  it('passes only names runReportFor reads, and leaves out the two that carry a prompt or a token', () => {
    const names = RUN_ENV_PASS.map((p) => p.name);
    expect(names.filter((n) => !(RUN_REPORT_ENV_NAMES as readonly string[]).includes(n))).toEqual([]);
    expect(names).not.toContain('COPILOT_AGENT_PROMPT');
    expect(names).not.toContain('GITHUB_COPILOT_GIT_TOKEN');
  });

  it('is one quoted word after the flag; a URL, path or id is passed as set or not set', () => {
    const [flag, word] = runEnvWords();
    expect(flag).toBe('--run-env');
    expect(word!.startsWith('"CLAUDE_CODE_ENTRYPOINT=$CLAUDE_CODE_ENTRYPOINT,')).toBe(true);
    for (const n of ['DEVIN_PROJECT_DIR', 'JENKINS_URL', 'BUILD_ID', 'CODEX_THREAD_ID']) expect(word).toContain(`${n}=\${${n}:+1}`);
    expect(hasRunEnvWords(`/usr/bin/env -i /h/governagents hook claude-code --timeout 600 ${runEnvWords().join(' ')}`)).toBe(true);
    expect(hasRunEnvWords('/usr/bin/env -i /h/governagents hook claude-code --timeout 600')).toBe(false);
    expect(hasRunEnvWords(42)).toBe(false);
  });

  it('the shell expands it: values for the runtime\'s and CI\'s words, 1 for the rest, nothing else', () => {
    const r = spawnSync('/bin/sh', ['-c', `printf '%s\\n' ${runEnvWords().join(' ')}`], { encoding: 'utf8', env: { PATH: '/usr/bin:/bin', CLAUDE_CODE_ENTRYPOINT: 'sdk-py', GITHUB_ACTIONS: 'true', GITHUB_EVENT_NAME: 'schedule', JENKINS_URL: 'https://ci.example/secret', DEVIN_PROJECT_DIR: '/home/ubuntu/repo', GITHUB_TOKEN: 'ghs_secret' } });
    const [flag, word] = r.stdout.split('\n');
    expect(flag).toBe('--run-env');
    for (const leaked of ['ci.example', '/home/ubuntu', 'ghs_secret']) expect(word).not.toContain(leaked);
    expect(parseRunEnvWord(word!)).toEqual({ CLAUDE_CODE_ENTRYPOINT: 'sdk-py', DEVIN_PROJECT_DIR: '1', GITHUB_ACTIONS: 'true', GITHUB_EVENT_NAME: 'schedule', JENKINS_URL: '1' });
  });

  it('drops names it does not pass, empty values, unexpanded $NAME (no shell), and long values; never throws', () => {
    expect(parseRunEnvWord('CLAUDE_CODE_ENTRYPOINT=cli,GITHUB_ACTIONS=$GITHUB_ACTIONS,JENKINS_URL=1,X=1,CI=,=1,junk')).toEqual({ CLAUDE_CODE_ENTRYPOINT: 'cli', JENKINS_URL: '1' });
    expect(parseRunEnvWord(`CI_PIPELINE_SOURCE=${'a'.repeat(129)}`)).toEqual({});
    expect(parseRunEnvWord('"CLAUDE_CODE_ENTRYPOINT=$CLAUDE_CODE_ENTRYPOINT"')).toEqual({});
    expect(parseRunEnvWord('')).toEqual({});
  });

  it('is read beside the other flags, in either form; a second one or a bare flag is ignored, never a deny', () => {
    expect(parseHookArgs(['claude-code', '--timeout', '600', '--run-env', 'CLAUDE_CODE_ENTRYPOINT=cli,CI=true'])).toEqual({ ok: true, runtime: 'claude-code', timeoutSeconds: 600, runEnv: { CLAUDE_CODE_ENTRYPOINT: 'cli', CI: 'true' } });
    expect(parseHookArgs(['codex', '--run-env=GITLAB_CI=true', '--timeout=30', '--run-label', 'ci'])).toEqual({ ok: true, runtime: 'codex', timeoutSeconds: 30, runLabel: 'ci', runEnv: { GITLAB_CI: 'true' } });
    expect(parseHookArgs(['claude-code', '--timeout', '600', '--run-env', 'CI=true', '--run-env', 'GITLAB_CI=true'])).toEqual({ ok: true, runtime: 'claude-code', timeoutSeconds: 600, runEnv: { CI: 'true' } });
    expect(parseHookArgs(['claude-code', '--timeout', '600', '--run-env'])).toEqual({ ok: true, runtime: 'claude-code', timeoutSeconds: 600 });
    expect(parseHookArgs(['claude-code', '--run-env', '--timeout', '600'])).toEqual({ ok: true, runtime: 'claude-code', timeoutSeconds: 600 });
    // the shell found none of the variables: nothing to say
    expect(parseHookArgs(['claude-code', '--timeout', '600', '--run-env', 'CLAUDE_CODE_ENTRYPOINT=,CI=,JENKINS_URL='])).toEqual({ ok: true, runtime: 'claude-code', timeoutSeconds: 600 });
  });
});

const sandbox = hookSandbox();
let stub: Stub | null = null;
afterEach(() => { stub?.stop(); stub = null; });

function io(stdin: string): HookIo {
  const started = performance.now();
  return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - started, setTimer: (fn, ms) => { const t = setTimeout(fn, ms); return () => clearTimeout(t); } };
}
const deps = (url: string, hookEnv: Record<string, string> = {}): Partial<HookDeps> => ({
  loadConfig: () => ({ ok: true, config: sandbox.config(url) }),
  readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }),
  notifier: { notify: () => {} },
  pin: null,
  bundleStore: () => null,
  hookEnv,
});
const PRE = { session_id: 'sess-run', transcript_path: '/home/dev/.claude/projects/x.jsonl', cwd: '/home/dev/app', permission_mode: 'bypassPermissions', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'git status' }, tool_use_id: 'toolu_run' };

describe('the decision is the same with and without a run label', () => {
  for (const outcome of ['allow', 'deny'] as const) {
    it(`${outcome}: the same answer; the label rides in swayantra_run`, async () => {
      stub = startStub(() => json(decision({ outcome, reason: outcome === 'deny' ? 'denied by policy (run)' : 'allowed by policy' })), { publicKey: sandbox.publicKey, localProfile: (req) => json(testLocalProfile(TENANT, { agentId: req.headers.get('x-swayantra-agent') })) });
      const plain = await runHook(['claude-code', '--timeout', '30'], io(JSON.stringify(PRE)), deps(stub.url));
      const labelled = await runHook(['claude-code', '--timeout', '30', '--run-label', 'schedule'], io(JSON.stringify(PRE)), deps(stub.url, { GITHUB_ACTIONS: 'true', GITHUB_EVENT_NAME: 'schedule' }));
      expect([labelled.exitCode, labelled.stdout, labelled.stderr]).toEqual([plain.exitCode, plain.stdout, plain.stderr]);
      const posts = stub.requests.filter((q) => q.method === 'POST' && q.path === `/t/${TENANT}/hooks/claude-code`);
      expect(posts).toHaveLength(2);
      expect(posts[0]!.json![WIRE_RUN_FIELD]).toBeUndefined();
      expect(posts[1]!.json![WIRE_RUN_FIELD]).toEqual({ label: 'schedule', ci: 'github', ciEvent: 'schedule' });
      expect(posts[1]!.json).toMatchObject({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: posts[0]!.json!.tool_input });
    }, 30_000);
  }

  it('--run-env: the same answer; its signals ride in swayantra_run, under the hook\'s own environment', async () => {
    stub = startStub(() => json(decision({ outcome: 'allow', reason: 'allowed by policy' })), { publicKey: sandbox.publicKey, localProfile: (req) => json(testLocalProfile(TENANT, { agentId: req.headers.get('x-swayantra-agent') })) });
    const plain = await runHook(['claude-code', '--timeout', '30'], io(JSON.stringify(PRE)), deps(stub.url));
    const passed = await runHook(['claude-code', '--timeout', '30', '--run-env', 'CLAUDE_CODE_ENTRYPOINT=sdk-py,GITHUB_ACTIONS=true,GITHUB_EVENT_NAME=schedule'], io(JSON.stringify(PRE)), deps(stub.url));
    const both = await runHook(['claude-code', '--timeout', '30', '--run-env', 'GITHUB_ACTIONS=true,GITHUB_EVENT_NAME=schedule'], io(JSON.stringify(PRE)), deps(stub.url, { GITHUB_EVENT_NAME: 'push' }));
    expect([passed.exitCode, passed.stdout, passed.stderr]).toEqual([plain.exitCode, plain.stdout, plain.stderr]);
    expect([both.exitCode, both.stdout, both.stderr]).toEqual([plain.exitCode, plain.stdout, plain.stderr]);
    const posts = stub.requests.filter((q) => q.method === 'POST' && q.path === `/t/${TENANT}/hooks/claude-code`);
    expect(posts).toHaveLength(3);
    expect(posts[0]!.json![WIRE_RUN_FIELD]).toBeUndefined();
    expect(posts[1]!.json![WIRE_RUN_FIELD]).toEqual({ entrypoint: 'sdk-py', ci: 'github', ciEvent: 'schedule' });
    expect(posts[2]!.json![WIRE_RUN_FIELD]).toEqual({ ci: 'github', ciEvent: 'push' });
  }, 30_000);

  it('a label that does not read: the call goes on, with a note on stderr', async () => {
    stub = startStub(() => json(decision({ outcome: 'allow', reason: 'allowed by policy' })), { publicKey: sandbox.publicKey, localProfile: (req) => json(testLocalProfile(TENANT, { agentId: req.headers.get('x-swayantra-agent') })) });
    const r = await runHook(['claude-code', '--timeout', '30', '--run-label', 'nightly'], io(JSON.stringify(PRE)), deps(stub.url));
    expect(r.exitCode).toBe(0);
    expect(r.stderr).toContain('ignored --run-label "nightly"');
    const posts = stub.requests.filter((q) => q.method === 'POST' && q.path === `/t/${TENANT}/hooks/claude-code`);
    expect(posts).toHaveLength(1);
    expect(posts[0]!.json![WIRE_RUN_FIELD]).toBeUndefined();
  }, 30_000);
});
