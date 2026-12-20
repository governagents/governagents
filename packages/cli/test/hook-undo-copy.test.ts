/**
 * The copy the hook saves before a risky command (`src/hook/undo-copy.ts`): which calls get one, what is said and sent
 * about it, and that a copy that cannot be made never changes the answer. Through the whole hook, in local mode and
 * with a workspace (a local stub).
 */
import { afterAll, beforeEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { parseWireUndoCopy, WIRE_UNDO_FIELD } from '@governagents/connectors/hooks';
import { parseHookConfig } from '../src/hook/config';
import { runHook, type HookDeps, type HookIo } from '../src/hook/main';
import { withUndoWords } from '../src/hook/undo-copy';
import { listCopies, restoreCopy } from '../src/undo/store';
import { undoDir, undoSettingsFile } from '../src/undo/settings';
import { decision, hookSandbox, json, startStub, testLocalProfile, TENANT, type Stub } from './helpers/control-plane';
import { PRE_TOOL_USE } from './helpers/hook';

const ROOT = realpathSync(mkdtempSync(path.join(tmpdir(), 'ga-undo-hook-')));
const sandbox = hookSandbox();
const stubs: Stub[] = [];
afterAll(() => { for (const s of stubs) s.stop(); rmSync(ROOT, { recursive: true, force: true }); rmSync(sandbox.dir, { recursive: true, force: true }); });

let state: string;
let repo: string;
beforeEach(() => {
  const home = mkdtempSync(path.join(ROOT, 'home-'));
  state = path.join(home, '.governagents');
  repo = path.join(home, 'app');
  mkdirSync(state, { mode: 0o700 });
  mkdirSync(path.join(repo, '.git'), { recursive: true });
  mkdirSync(path.join(repo, 'src'));
  writeFileSync(path.join(repo, 'src', 'a.ts'), 'let a = 1;\n');
});

const io = (stdin: string): HookIo => { const t = performance.now(); return { readStdin: async () => stdin, write: async () => {}, now: () => performance.now() - t, setTimer: (fn, ms) => { const x = setTimeout(fn, ms); return () => clearTimeout(x); } }; };
const call = (command: string) => JSON.stringify({ ...PRE_TOOL_USE, cwd: repo, tool_input: { command } });
const turnOff = () => { mkdirSync(undoDir(state), { recursive: true }); writeFileSync(undoSettingsFile(state), '{"enabled":false}'); };

async function governed(command: string, opts: { answer?: Record<string, unknown>; profile?: Record<string, unknown>; deps?: Partial<HookDeps> } = {}) {
  const s = startStub(() => json(decision({ outcome: 'allow', ...opts.answer })), { publicKey: sandbox.publicKey, localProfile: () => json(testLocalProfile(TENANT, opts.profile ?? {})) });
  stubs.push(s);
  const r = await runHook(['claude-code', '--timeout', '20'], io(call(command)), { loadConfig: () => ({ ok: true, config: sandbox.config(s.url, { stateDir: state }) }), readKey: () => ({ ok: true, pem: sandbox.privateKeyPem }), notifier: { notify: () => {} }, pin: null, ...opts.deps });
  expect(r.exitCode).toBe(0);
  expect(s.requests).toHaveLength(1);
  return { r, body: s.requests[0]!.json!, report: parseWireUndoCopy(s.requests[0]!.json![WIRE_UNDO_FIELD]) };
}

describe('with a workspace', () => {
  it('a command that can lose files: the copy is there before the call is sent, and the facts travel with it', async () => {
    const { r, body, report } = await governed('rm -rf src');
    const [copy] = listCopies(state, repo);
    expect(report).toEqual({ v: 1, state: 'saved', id: copy!.id, files: 1, bytes: 11 });
    expect(r.stderr).toContain('A copy of this project was saved first');
    expect(JSON.stringify(body[WIRE_UNDO_FIELD])).not.toContain('app');
    rmSync(path.join(repo, 'src'), { recursive: true });
    expect(restoreCopy(state, copy!.id)).toEqual({ restored: 1, failed: [] });
  });

  it('a command that loses nothing in the project: no copy, no field', async () => {
    for (const command of ['git status', 'rm -rf node_modules', 'curl https://example.test']) {
      const { body } = await governed(command);
      expect(WIRE_UNDO_FIELD in body).toBe(false);
    }
    expect(existsSync(undoDir(state))).toBe(false);
  });

  it('the workspace can switch copies off, and this computer can switch them on again', async () => {
    expect((await governed('rm -rf src', { profile: { undo: { enabled: false } } })).report).toBeNull();
    mkdirSync(undoDir(state), { recursive: true });
    writeFileSync(undoSettingsFile(state), '{"enabled":true}');
    expect((await governed('rm -rf src', { profile: { undo: { enabled: false } } })).report).toMatchObject({ state: 'saved' });
  });

  it('a copy that cannot be made is reported, and the call goes on', async () => {
    writeFileSync(path.join(repo, 'big'), Buffer.alloc(12_000_000));
    const { r, report } = await governed('rm -rf src', { profile: { undo: { maxDiskMb: 10 } } });
    expect(report).toEqual({ v: 1, state: 'failed', code: 'too-large', reason: 'it needs 11 MB and the limit is 10 MB' });
    expect(r.stderr).toContain('No copy of this project could be saved first (it needs 11 MB and the limit is 10 MB)');
  });

  it('a copy that breaks changes nothing', async () => {
    const plain = await governed('rm -rf src', { profile: { undo: { enabled: false } } });
    const broken = await governed('rm -rf src', { deps: { undoCopy: () => { throw new Error('boom'); } } });
    expect(broken.report).toBeNull();
    expect(broken.r.stdout).toBe(plain.r.stdout);
  });

  it('a question in front of the session says there is a copy', async () => {
    const { r } = await governed('rm -rf src', { answer: { outcome: 'ask', reason: 'Recursive delete.' } });
    expect(r.stdout).toContain('Recursive delete. A copy of this project was saved first: governagents undo brings it back.');
  });
});

describe('in local mode', () => {
  const local = async (command: string, runtime = 'claude-code', extra: Record<string, unknown> = {}) => {
    const config = parseHookConfig(JSON.stringify({ version: 1, mode: 'local', ...extra }), { source: 'user', account: { name: 'dev', uid: process.getuid?.() ?? 0, home: path.dirname(state) }, path: path.join(state, 'config.json') });
    return runHook([runtime, '--timeout', '20'], io(runtime === 'codex' ? JSON.stringify({ ...JSON.parse(call(command)) as object, turn_id: 't', model: 'm' }) : call(command)), { loadConfig: () => config });
  };
  const copies = () => listCopies(state, repo).length;

  it.skipIf(process.platform === 'win32')('a question, or an allow with a note, comes with a copy; a deny does not', async () => {
    expect((await local('rm -rf ~')).stdout).toContain('"deny"');
    expect(copies()).toBe(0);
    expect((await local('git clean -fdx', 'codex', { whenItCannotAsk: 'deny' })).stdout).toContain('"deny"');
    expect(copies()).toBe(0);
    expect((await local('git clean -fdx', 'codex')).stderr).toContain('governagents undo brings it back');
    expect(copies()).toBe(1);
    expect((await local('git clean -fdx')).stdout).toContain('governagents undo brings it back');
  });

  it.skipIf(process.platform === 'win32')('switched off, there is no copy and no word of one', async () => {
    turnOff();
    const r = await local('git clean -fdx');
    expect(r.stdout).toContain('"ask"');
    expect(`${r.stdout}${r.stderr}`).not.toContain('undo');
    expect(copies()).toBe(0);
  });
});

describe('the words and the wire', () => {
  it('a failed copy keeps the words that the loss is final', () => {
    expect(withUndoWords('Discard. This cannot be undone.', { v: 1, state: 'failed', code: 'too-slow', reason: 'it took longer than 10 seconds' })).toBe('Discard. This cannot be undone. No copy of this project could be saved first (it took longer than 10 seconds), so governagents undo cannot bring back what this loses.');
    expect(withUndoWords('Rewrite git history.', { v: 1, state: 'saved', id: '20260101-000000-abcd', files: 1, bytes: 1, gitOutside: true })).toContain('without its git history');
  });
  it('only a report whose every field reads is taken', () => {
    const ok = { v: 1, state: 'saved', id: '20260101-000000-abcd', files: 1, bytes: 2 } as const;
    expect(parseWireUndoCopy({ ...ok, leftOut: ['node_modules', 4, 'a\nb'], unread: 0, extra: 'x' })).toEqual({ ...ok, leftOut: ['node_modules'] });
    for (const bad of [null, [], 'x', { ...ok, v: 2 }, { ...ok, id: '../x' }, { ...ok, files: -1 }, { ...ok, bytes: '2' }, { v: 1, state: 'failed', code: 'X Y', reason: 'r' }, { v: 1, state: 'failed', code: 'x', reason: 'a\u001b[0m' }]) expect(parseWireUndoCopy(bad)).toBeNull();
  });
});
