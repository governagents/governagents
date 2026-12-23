/** `governagents claims`: what is read on the computer, what leaves it, and that nothing it does can hold the agent. */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { lookAtClaimedFiles } from '../src/claims/files';
import { githubRepoOf, gitPlace } from '../src/claims/git';
import { claimsMain, type ClaimsDeps } from '../src/claims/main';
import type { HookConfig } from '../src/hook/config';
import { parseLocalProfile, type LocalProfile } from '../src/hook/local-profile';
import { TENANT, testLocalProfile } from './helpers/control-plane';

let dir: string;
beforeEach(() => { dir = mkdtempSync(path.join(tmpdir(), 'claims-')); });
afterEach(() => rmSync(dir, { recursive: true, force: true }));
const put = (name: string, text = 'x') => { const p = path.join(dir, name); mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, text); return p; };

const SHA = 'a'.repeat(40);
const repo = (config = '[remote "origin"]\n\turl = git@github.com:acme/shop.git\n') => { put('.git/HEAD', 'ref: refs/heads/main\n'); put('.git/refs/heads/main', `${SHA}\n`); put('.git/config', config); };
const profileWith = (claims: unknown): LocalProfile => {
  const body = testLocalProfile(TENANT, { claims });
  const r = parseLocalProfile(body, { tenant: TENANT, agentId: String(body.agentId) });
  if (!r.ok) throw new Error(r.reason);
  return r.profile;
};
async function run(runtime: string, payload: unknown, over: Partial<ClaimsDeps> = {}, claims: unknown = { enabled: true, modelReading: false }) {
  const sent: string[] = []; const out: string[] = []; const err: string[] = [];
  const code = await claimsMain([runtime], {
    stdin: async () => (typeof payload === 'string' ? payload : JSON.stringify(payload)), out: (t) => out.push(t), err: (l) => err.push(l),
    config: () => ({ ok: true, config: {} as HookConfig }), profile: () => profileWith(claims),
    send: async (_c, body) => { sent.push(body); return { status: 202 }; }, git: gitPlace, cwd: () => dir, ...over,
  });
  return { code, out, err, sent, body: sent[0] ? JSON.parse(sent[0]) : null };
}
const stop = (message: unknown) => ({ session_id: 's1', cwd: dir, hook_event_name: 'Stop', stop_hook_active: false, last_assistant_message: message });

describe('governagents claims', () => {
  it('sends the kinds of claim, the commit and counts, and never the message or a file name', async () => {
    repo();
    put('src/auth.ts');
    const r = await run('claude-code', stop('All tests pass. I updated `src/auth.ts` and `src/secret-name.ts` for the Falcon project.'));
    expect(r.body).toEqual({ v: 1, runtime: 'claude-code', sessionId: 's1', types: ['tests-pass', 'files-changed'], files: { named: 2, missing: 1, oldestChangeAt: expect.any(String) }, commit: { sha: SHA, repo: 'acme/shop' } });
    for (const word of ['Falcon', 'auth.ts', 'secret-name', dir]) expect(r.sent[0]).not.toContain(word);
    expect([r.code, r.out, r.err]).toEqual([0, [], []]);
  });
  it('reads ChatGPT (Codex) and Grok Build (Cursor) messages where each keeps them', async () => {
    const codex = await run('codex', { ...stop('The build passes.'), turn_id: 't9' });
    expect([codex.body.types, codex.body.turnId, codex.out]).toEqual([['build-passes'], 't9', ['{}']]);
    const cursor = await run('cursor', { conversation_id: 'c1', generation_id: 'g1', hook_event_name: 'afterAgentResponse', text: 'Deployed.', workspace_roots: [dir] });
    expect([cursor.body.sessionId, cursor.body.turnId, cursor.body.types, cursor.out]).toEqual(['c1', 'g1', ['deployed'], []]);
  });
  it('sends nothing while the setting is off, without a profile, without a claim, or with nothing to read', async () => {
    const message = stop('All tests pass.');
    for (const claims of ['', { enabled: false, modelReading: true }, { enabled: 'yes' }, null]) expect((await run('claude-code', message, {}, claims)).sent).toEqual([]);
    expect((await run('claude-code', message, { profile: () => null })).sent).toEqual([]);
    expect((await run('claude-code', stop('Here is how it works.'))).sent).toEqual([]);
    expect((await run('codex', stop(null))).sent).toEqual([]);
  });
  it('with the AI reading on, the message goes too, with secrets masked', async () => {
    const key = `ghp_${'A1b2C3d4E5f6'.repeat(3)}`;
    const r = await run('claude-code', stop(`I checked everything with ${key}.`), {}, { enabled: true, modelReading: true });
    expect(r.body.types).toEqual([]);
    expect(r.body.text).toContain('I checked everything with');
    expect(r.sent[0]).not.toContain(key);
  });
  it('always exits 0, whatever goes wrong', async () => {
    const message = stop('All tests pass.');
    const broken = [
      await run('claude-code', 'not json'), await run('claude-code', message, { send: async () => { throw new Error('offline'); } }), await run('claude-code', message, { send: async () => ({ status: 500 }) }),
      await run('claude-code', message, { config: () => ({ ok: false, reason: 'not configured' }) }), await run('claude-code', [1]), await run('copilot-cli', message),
    ];
    for (const r of broken) expect([r.code, r.out]).toEqual([0, []]);
    expect(broken[1]!.err[0]).toContain('offline');
    expect((await run('codex', 'not json')).out).toEqual(['{}']);
  });
});

describe('the files a claim names', () => {
  it('finds a shortened path, counts one that is not there, and leaves out what it could not settle', () => {
    const old = put('packages/web/src/login.tsx');
    utimesSync(old, new Date('2026-01-01T00:00:00Z'), new Date('2026-01-01T00:00:00Z'));
    put('a.ts');
    expect(lookAtClaimedFiles(['a.ts', 'src/login.tsx', 'gone.ts'], dir, dir)).toEqual({ named: 3, missing: 1, oldestChangeAt: '2026-01-01T00:00:00.000Z' });
    expect(lookAtClaimedFiles(['gone.ts'], dir, dir, { max: 1 })).toBeNull();
    expect(lookAtClaimedFiles([], dir, dir)).toBeNull();
  });
});

describe('the commit and the repository', () => {
  it('reads GitHub remotes only', () => {
    for (const u of ['https://github.com/acme/shop.git', 'git@github.com:acme/shop.git', 'ssh://git@github.com/acme/shop', 'https://token@github.com/acme/shop']) expect(githubRepoOf(u)).toBe('acme/shop');
    for (const u of ['https://gitlab.com/acme/shop.git', 'https://github.com.evil.com/acme/shop', '/srv/shop.git', '']) expect(githubRepoOf(u)).toBeNull();
  });
  it('reads a packed branch, a folder below the root and a folder without Git', () => {
    put('.git/HEAD', 'ref: refs/heads/main\n'); put('.git/packed-refs', `# pack-refs\n${SHA} refs/heads/main\n`);
    mkdirSync(path.join(dir, 'x/y'), { recursive: true });
    expect(gitPlace(path.join(dir, 'x/y'))).toEqual({ root: dir, sha: SHA, repo: null });
    rmSync(path.join(dir, '.git'), { recursive: true });
    expect(gitPlace(dir)?.root).not.toBe(dir);
  });
});
