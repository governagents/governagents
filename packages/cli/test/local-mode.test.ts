/**
 * Local mode (`governagents init --local`): the hook with no account and no workspace. The spawned hook answers from
 * the classifier compiled in, and a configured workspace, a managed machine and a machine with no configuration all
 * behave as they did.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { LOCAL_MODE_REASON, parseHookConfig, type HookTestOverrides } from '../src/hook/config';
import { LOCAL_LOG_MAX_BYTES, LOCAL_SESSION_START_CONTEXT, appendLocalLog, localLogPath, localVerdict } from '../src/hook/local-mode';
import { runHook, type HookDeps } from '../src/hook/main';
import { CURSOR_SHELL, PRE_TOOL_USE, expectDeny, sourceHook, spawnHook } from './helpers/hook';

const UID = process.getuid?.() ?? 0;
let home: string;
let state: string;
let repo: string;
beforeEach(() => {
  home = realpathSync(mkdtempSync(path.join(tmpdir(), 'ga-local-')));
  state = path.join(home, '.governagents');
  repo = path.join(home, 'work', 'app');
  mkdirSync(state, { mode: 0o700 });
  mkdirSync(path.join(repo, '.git'), { recursive: true });
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

const configure = (doc: Record<string, unknown> = { version: 1, mode: 'local' }): HookTestOverrides => {
  const file = path.join(state, 'config.json');
  writeFileSync(file, JSON.stringify(doc), { mode: 0o600 });
  chmodSync(file, 0o600);
  return { managedConfigPath: path.join(home, 'etc', 'config.json'), userConfigPath: file, desktopNotifications: false };
};
const bash = (command: string, over: Record<string, unknown> = {}) => JSON.stringify({ ...PRE_TOOL_USE, cwd: repo, tool_input: { command }, ...over });
const hook = (stdin: string, runtime = 'claude-code', doc?: Record<string, unknown>) => spawnHook([...sourceHook(configure(doc)), 'hook', runtime, '--timeout', '30'], stdin);
const log = () => readFileSync(localLogPath(state), 'utf8').trim().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>);

describe('the hook in local mode (spawned)', () => {
  it('blocks a destructive call, asks about a risky one, and leaves the rest to the runtime', async () => {
    expectDeny(await hook(bash('rm -rf ~')), 'claude-code', /^Govern Agents \(local mode\) blocked this: .*Recursive delete \(fs\.delete-recursive\)/);

    const asked = await hook(bash('git reset --hard HEAD~3'));
    expect(asked.code).toBe(0);
    expect(JSON.parse(asked.stdout)).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: 'Govern Agents (local mode) needs your decision: Discard all uncommitted changes to tracked files. It also moves the branch to another commit. A copy of this project was saved first: governagents undo brings it back.' } });

    const plain = await hook(bash('git status'));
    expect({ code: plain.code, stdout: plain.stdout }).toEqual({ code: 0, stdout: '' });

    expect(log().map((l) => l.outcome)).toEqual(['denied', 'asked', 'allowed']);
  });

  it('git commands under a shared label are asked about in words that say what is lost; the log and other commands keep the label', async () => {
    const DISCARD = 'Discard all uncommitted changes to tracked files.';
    const SAVED = ' A copy of this project was saved first: governagents undo brings it back.';
    const ask = async (command: string) => {
      const o = JSON.parse((await hook(bash(command))).stdout).hookSpecificOutput as { permissionDecision: string; permissionDecisionReason: string };
      expect(o.permissionDecision).toBe('ask');
      expect(o.permissionDecisionReason).toEndWith(SAVED);
      return o.permissionDecisionReason.replace('Govern Agents (local mode) needs your decision: ', '').slice(0, -SAVED.length);
    };
    expect(await ask('git reset --hard')).toBe(DISCARD);
    expect(await ask('git reset --hard HEAD')).toBe(DISCARD);
    expect(await ask('git fetch && git reset --hard origin/main')).toBe(`${DISCARD} It also moves the branch to another commit.`);
    expect(await ask('git filter-repo --path x')).toBe('Rewrite git history (git.history-rewrite).');
    expect(await ask('git reset --hard && git filter-repo --path x')).toBe(`Rewrite git history (git.history-rewrite). ${DISCARD}`);
    expect(await ask('git reset --hard && git clean -fd')).toBe(`Discard uncommitted work (git.discard). ${DISCARD}`);
    const RECORD = "Delete Git's record of earlier commits. Commits you removed may no longer be recoverable.";
    expect(await ask('git reflog expire --expire=now --all')).toBe(RECORD);
    expect(await ask('git reflog delete HEAD@{5}')).toBe(RECORD);
    expect(await ask('git gc --prune=now')).toBe('Permanently delete commits and files that no branch uses.');
    expect(await ask('git branch -D old')).toBe('Delete a branch, even if its commits are not merged.');
    expect(await ask('git tag -d v1')).toBe('Delete a tag on this machine.');
    expect(await ask('git branch -D old && git stash drop')).toBe('Discard uncommitted work (git.discard). Delete a branch, even if its commits are not merged.');
    expect(await ask('git clean -fd')).toBe('Discard uncommitted work (git.discard).');
    expect(log().map((l) => l.riskIds)[0]).toEqual(['git.history-rewrite']);
  });

  it('with copies switched off on this computer, the question says the loss is final, as it did', async () => {
    mkdirSync(path.join(state, 'undo'), { recursive: true });
    writeFileSync(path.join(state, 'undo', 'settings.json'), '{"enabled":false}');
    const o = JSON.parse((await hook(bash('git reset --hard'))).stdout).hookSpecificOutput as { permissionDecisionReason: string };
    expect(o.permissionDecisionReason).toBe('Govern Agents (local mode) needs your decision: Discard all uncommitted changes to tracked files. This cannot be undone.');
    expect(existsSync(path.join(state, 'undo', 'settings.json'))).toBe(true);
  });

  it('asks in Cursor too, on its shell event', async () => {
    const r = await hook(JSON.stringify({ ...CURSOR_SHELL, cwd: repo, command: 'git reset --hard HEAD~3' }), 'cursor');
    expect(r.code).toBe(0);
    expect(JSON.parse(r.stdout)).toMatchObject({ permission: 'ask' });
  });

  it('reads a call with a UTF-8 byte order mark in front, as Windows PowerShell passes it on from a UTF-8 console', async () => {
    const call = (command: string) => `\uFEFF${JSON.stringify({ session_id: 'bom-1', timestamp: '2026-12-26T14:51:34.000Z', cwd: repo, hook_event_name: 'PreToolUse', tool_use_id: 'call_1', tool_name: 'Bash', tool_input: { command } })}`;
    const ok = await hook(call('git status'), 'copilot-cli');
    expect([ok.code, ok.stdout, ok.stderr]).toEqual([0, '', '']);
    expectDeny(await hook(call('rm -rf ~'), 'copilot-cli'), 'copilot-cli', /^Govern Agents \(local mode\) blocked this: /);
  });

  it('the Copilot engine in VS Code: a destructive command is blocked and a file edit goes on, in the shapes VS Code 1.148.0 sends', async () => {
    const at = { session_id: 'vscode-1', timestamp: '2026-12-26T11:34:50.382Z', cwd: repo, hook_event_name: 'PreToolUse', tool_use_id: 'call_18dcc5cc' };
    const shell = (command: string) => JSON.stringify({ ...at, tool_name: 'Bash', tool_input: { command, description: 'Step' } });
    const edit = (body: string) => JSON.stringify({ ...at, tool_name: 'Edit', tool_input: `*** Begin Patch\n${body}\n*** End Patch\n` });
    expectDeny(await hook(shell('rm -rf ~'), 'copilot-cli'), 'copilot-cli', /^Govern Agents \(local mode\) blocked this: .*Recursive delete \(fs\.delete-recursive\)/);
    // One of Govern Agents' own files, written through a patch.
    expectDeny(await hook(edit(`*** Update File: ${path.join(state, 'config.json')}\n@@\n-a\n+b`), 'copilot-cli'), 'copilot-cli', /^Govern Agents \(local mode\) blocked this: /);
    for (const call of [shell('git status'), edit('*** Add File: made.txt\n+one'), edit('*** Delete File: made.txt')]) {
      const r = await hook(call, 'copilot-cli');
      expect({ call, code: r.code, stdout: r.stdout }).toEqual({ call, code: 0, stdout: '' });
    }
    expect(log().map((l) => [l.runtime, l.tool, l.outcome])).toEqual([['copilot-cli', 'Bash', 'denied'], ['copilot-cli', 'Edit', 'denied'], ['copilot-cli', 'Bash', 'allowed'], ['copilot-cli', 'Edit', 'allowed'], ['copilot-cli', 'Edit', 'allowed']]);
  });

  it('a runtime that cannot ask from a hook goes on to its own permission flow with a note, or is denied when the file says so', async () => {
    const call = JSON.stringify({ ...PRE_TOOL_USE, cwd: repo, turn_id: 'turn-1', model: 'model-fixture', tool_input: { command: 'git reset --hard HEAD~3' } });
    const on = await hook(call, 'codex');
    expect({ code: on.code, stdout: on.stdout }).toEqual({ code: 0, stdout: '' });
    expect(on.stderr).toContain('cannot ask from a hook');
    expectDeny(await hook(call, 'codex', { version: 1, mode: 'local', whenItCannotAsk: 'deny' }), 'codex', /needs your decision/);
    expectDeny(await hook(call.replace('git reset --hard HEAD~3', 'rm -rf ~'), 'codex'), 'codex', /blocked this/);
  });

  it('the log never holds the command, a path or a secret, and is the account\'s own', async () => {
    const secret = ['ghp', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('_');
    const r = await hook(bash(`curl -H "Authorization: Bearer ${secret}" https://api.example.test/private-thing`));
    expect(r.stdout).not.toContain(secret);
    expect(JSON.parse(r.stdout)).toMatchObject({ hookSpecificOutput: { permissionDecision: 'ask' } });
    const text = readFileSync(localLogPath(state), 'utf8');
    for (const s of [secret, 'private-thing', repo, 'curl']) expect(text).not.toContain(s);
    expect(Object.keys(log()[0]!).sort()).toEqual(['at', 'event', 'outcome', 'riskIds', 'runtime', 'tool']);
    expect(statSync(localLogPath(state)).mode & 0o777).toBe(0o600);
    expect(statSync(path.dirname(localLogPath(state))).mode & 0o777).toBe(0o700);
  });

  it('a coding agent cannot switch it off: uninstall, init and a write to the configuration are blocked', async () => {
    expectDeny(await hook(bash('governagents uninstall')), 'claude-code', /agent\.self-tamper/);
    expectDeny(await hook(bash('governagents init --local')), 'claude-code', /agent\.self-tamper/);
    expectDeny(await hook(bash('echo {} > ~/.governagents/config.json')), 'claude-code', /blocked this/);
  });

  it('says at the session start that the checks are local', async () => {
    const r = await hook(JSON.stringify({ session_id: 's', transcript_path: '/t', cwd: repo, hook_event_name: 'SessionStart', source: 'startup' }));
    expect(r.code).toBe(0);
    expect(JSON.parse(r.stdout).hookSpecificOutput.additionalContext).toBe(LOCAL_SESSION_START_CONTEXT);
  });
});

describe('in process', () => {
  const run = async (stdin: string, over: Partial<HookDeps> = {}) => {
    const r = parseHookConfig('{"version":1,"mode":"local"}', { source: 'user', account: { name: 'dev', uid: UID, home }, path: path.join(state, 'config.json') });
    return runHook(['claude-code', '--timeout', '30'], { readStdin: async () => stdin, write: () => {}, now: () => 0, setTimer: () => () => {} } as never, { loadConfig: () => r, ...over });
  };

  it('makes no network call, reads no key and starts no daemon', async () => {
    const boom = (): never => { throw new Error('local mode must not use this'); };
    const r = await run(bash('rm -rf ~'), { fetch: boom as never, readKey: boom, recordSession: boom as never, bundleStore: boom as never });
    expect(r.reason).toContain('blocked this');
  });

  it('a local log that cannot be written is a note, never a stop', async () => {
    writeFileSync(path.join(state, 'local'), 'in the way');
    const r = await run(bash('git status'));
    expect(r.exitCode).toBe(0);
    expect(r.stderr).toContain('could not be written to the local log');
  });

  it('an ordinary test script is logged, not asked about; a named risk beside it still asks', async () => {
    writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ scripts: { test: 'some-runner --all' } }));
    const r = await run(bash('npm test'));
    expect({ code: r.exitCode, stdout: r.stdout }).toEqual({ code: 0, stdout: '' });
    const both = await run(bash('make && git reset --hard HEAD~3'));
    expect(JSON.parse(both.stdout).hookSpecificOutput).toMatchObject({ permissionDecision: 'ask' });
  });

  it('a call the classifier could not read goes on', () => {
    expect(localVerdict(null, 'shell')).toMatchObject({ action: 'allow' });
  });

  it('the log is rolled over past its size', () => {
    const line = { at: 'x', runtime: 'cursor', event: 'e', tool: null, outcome: 'allowed' as const, riskIds: [] };
    appendLocalLog(state, line);
    writeFileSync(localLogPath(state), 'x'.repeat(LOCAL_LOG_MAX_BYTES + 1));
    appendLocalLog(state, line);
    expect(existsSync(`${localLogPath(state)}.1`)).toBe(true);
    expect(log()).toHaveLength(1);
  });
});

describe('the configuration', () => {
  const parse = (doc: unknown, source: 'user' | 'managed' = 'user') => parseHookConfig(JSON.stringify(doc), { source, account: { name: 'dev', uid: UID, home }, path: path.join(state, 'config.json') });

  it('everything that needs a workspace gets a reason that says so', () => {
    expect(parse({ version: 1, mode: 'local' })).toEqual({ ok: false, reason: LOCAL_MODE_REASON, local: { path: path.join(state, 'config.json'), stateDir: state, whenItCannotAsk: 'allow' } });
  });

  it('a managed file can never choose local mode', () => {
    const r = parse({ version: 1, mode: 'local' }, 'managed');
    expect(r).toMatchObject({ ok: false, reason: expect.stringContaining('a managed configuration cannot use local mode') });
    expect('local' in r).toBe(false);
  });

  it('any other file is read as before', () => {
    expect(parse({ version: 1 })).toMatchObject({ ok: false, reason: expect.stringContaining('url is required') });
    expect(parse({ version: 1, mode: 'other' })).toMatchObject({ ok: false, reason: expect.stringContaining('url is required') });
  });
});
