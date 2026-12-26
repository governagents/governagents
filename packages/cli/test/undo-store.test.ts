/**
 * The copies `governagents undo` restores from (`src/undo/store.ts`), on real temporary folders. It runs on macOS,
 * Linux and Windows: the first test is the one that matters most, a deleted folder that comes back as it was.
 */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { clearCopies, diskUsed, listCopies, planRestore, projectDir, restoreCopy, saveCopy, withProjectLock, type ProjectCopy, type SaveInput } from '../src/undo/store';
import { resolveUndoSettings, UNDO_DEFAULTS, undoDir, undoSettingsFile, undoSettingsFrom } from '../src/undo/settings';

const WINDOWS = process.platform === 'win32';
let home: string;
let state: string;
let repo: string;
beforeEach(() => {
  home = fs.realpathSync(fs.mkdtempSync(path.join(tmpdir(), 'ga-undo-')));
  state = path.join(home, '.governagents');
  repo = path.join(home, 'work', 'app');
  fs.mkdirSync(state, { mode: 0o700 });
  fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
  put('.git/HEAD', 'ref: refs/heads/main\n');
});
afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

const at = (p: string) => path.join(repo, ...p.split('/'));
const put = (p: string, text: string | Buffer, mode?: number) => { fs.mkdirSync(path.dirname(at(p)), { recursive: true }); fs.writeFileSync(at(p), text); if (mode !== undefined) fs.chmodSync(at(p), mode); };
const read = (p: string) => fs.readFileSync(at(p), 'utf8');
const save = (over: Partial<SaveInput> = {}) => saveCopy({ stateDir: state, root: repo, why: ['fs.delete-recursive'], settings: { ...UNDO_DEFAULTS, maxSeconds: 60 }, ...over });
const saved = (over: Partial<SaveInput> = {}): ProjectCopy => { const r = save(over); if (!r.ok) throw new Error(`${r.code}: ${r.reason}`); return r.copy; };
const restored = (id: string, opts = {}) => { const r = restoreCopy(state, id, opts); if (!r || 'busy' in r) throw new Error('not restored'); return r; };
/** Every file of the project with its bytes, for an exact comparison. */
const tree = (dir = repo, base = ''): Record<string, string> => Object.assign({}, ...fs.readdirSync(dir, { withFileTypes: true }).map((e) => {
  const p = base ? `${base}/${e.name}` : e.name;
  return e.isDirectory() ? { [`${p}/`]: '', ...tree(path.join(dir, e.name), p) } : { [p]: e.isSymbolicLink() ? `-> ${fs.readlinkSync(path.join(dir, e.name))}` : fs.readFileSync(path.join(dir, e.name)).toString('base64') };
}));

describe('a copy brings back what was lost', () => {
  it('a deleted folder comes back exactly as it was', () => {
    put('src/app.ts', 'export const a = 1;\n');
    put('src/deep/er/data.bin', Buffer.from([0, 255, 10, 13, 0]));
    put('src/name with spaces é.txt', 'text\r\n');
    put('.env', 'KEY=value\n');
    fs.mkdirSync(at('src/empty'));
    const before = tree();
    const copy = saved();
    expect(copy).toMatchObject({ files: 5, unread: 0, leftOut: [], why: ['fs.delete-recursive'], root: repo });

    fs.rmSync(at('src'), { recursive: true });
    fs.rmSync(at('.env'));
    expect(planRestore(state, copy.id)!.missing.sort()).toEqual(['.env', 'src/app.ts', 'src/deep/er/data.bin', 'src/name with spaces é.txt']);
    expect(restored(copy.id)).toEqual({ restored: 4, failed: [] });
    expect(tree()).toEqual(before);
    expect(planRestore(state, copy.id)).toMatchObject({ missing: [], changed: [], newer: 0 });
  });

  it('the whole project folder comes back when it was deleted', () => {
    put('a/b.txt', 'b');
    const before = tree();
    const copy = saved();
    fs.rmSync(repo, { recursive: true });
    expect(restored(copy.id).failed).toEqual([]);
    expect(tree()).toEqual(before);
  });

  it('uncommitted work and the branch come back after git reset --hard', () => {
    const git = (...args: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', ...args], { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    fs.rmSync(at('.git'), { recursive: true });
    git('init', '-q');
    put('f.txt', 'one\n'); git('add', '.'); git('commit', '-qm', 'one');
    put('f.txt', 'two\n'); git('commit', '-qam', 'two');
    const head = git('rev-parse', 'HEAD');
    put('f.txt', 'not committed\n');
    const copy = saved({ why: ['git.discard'] });
    git('reset', '--hard', '-q', 'HEAD~1');
    expect(read('f.txt')).toBe('one\n');
    expect(restored(copy.id).failed).toEqual([]);
    expect(read('f.txt')).toBe('not committed\n');
    expect(git('rev-parse', 'HEAD')).toBe(head);
    expect(git('status', '--porcelain')).toBe('M f.txt');
  });

  it('files made after the copy stay, and a restore can be undone', () => {
    put('a.txt', 'old');
    const copy = saved();
    put('a.txt', 'new text');
    put('b.txt', 'made later');
    expect(planRestore(state, copy.id)).toMatchObject({ missing: [], changed: ['a.txt'], newer: 1 });
    const now = saved({ why: ['restore'], hold: copy.id });
    expect(restored(copy.id)).toEqual({ restored: 1, failed: [] });
    expect([read('a.txt'), read('b.txt')]).toEqual(['old', 'made later']);
    restored(now.id);
    expect(read('a.txt')).toBe('new text');
  });

  it('only one file or folder, or only what is gone', () => {
    put('a/1', '1'); put('a/2', '2'); put('ab/3', '3');
    const copy = saved();
    put('a/1', 'changed'); fs.rmSync(at('a/2')); fs.rmSync(at('ab'), { recursive: true });
    expect(restored(copy.id, { missingOnly: true, only: 'a' }).restored).toBe(1);
    expect(read('a/1')).toBe('changed');
    expect(fs.existsSync(at('ab'))).toBe(false);
    expect(restored(copy.id, { only: 'a/1' }).restored).toBe(1);
    expect(read('a/1')).toBe('1');
    expect(fs.existsSync(at('ab'))).toBe(false);
  });

  it.skipIf(WINDOWS)('keeps modes and links, and puts files back into a folder that was read only', () => {
    put('bin/run.sh', '#!/bin/sh\n', 0o755); put('secret', 's', 0o600); put('ro/x', 'x', 0o444);
    fs.symlinkSync('bin/run.sh', at('link'));
    fs.chmodSync(at('ro'), 0o555);
    const copy = saved();
    fs.chmodSync(at('ro'), 0o755);
    for (const p of ['bin', 'ro', 'secret', 'link']) fs.rmSync(at(p), { recursive: true });
    expect(restored(copy.id).failed).toEqual([]);
    expect([at('bin/run.sh'), at('secret'), at('ro/x'), at('ro')].map((p) => fs.statSync(p).mode & 0o777)).toEqual([0o755, 0o600, 0o444, 0o555]);
    expect(fs.readlinkSync(at('link'))).toBe('bin/run.sh');
    fs.chmodSync(at('ro'), 0o755);
  });

  it.skipIf(WINDOWS)('nothing is written through a folder that became a link', () => {
    put('data/x.txt', 'mine');
    const copy = saved();
    const other = path.join(home, 'other');
    fs.mkdirSync(other);
    fs.writeFileSync(path.join(other, 'x.txt'), 'not mine');
    fs.rmSync(at('data'), { recursive: true });
    fs.symlinkSync(other, at('data'));
    restored(copy.id, { missingOnly: true });
    expect(fs.readFileSync(path.join(other, 'x.txt'), 'utf8')).toBe('not mine');
    restored(copy.id);
    expect(fs.lstatSync(at('data')).isDirectory()).toBe(true);
    expect(read('data/x.txt')).toBe('mine');
    expect(fs.readFileSync(path.join(other, 'x.txt'), 'utf8')).toBe('not mine');
  });
});

describe('what a copy holds and what it costs', () => {
  it('leaves out the folders the settings name, git lock files, and says so', () => {
    put('node_modules/x/index.js', 'x'); put('pkg/node_modules/y.js', 'y'); put('a.txt', 'a'); put('.git/index.lock', ''); put('.git/refs/heads/venv/x', 'sha');
    const copy = saved();
    expect(copy).toMatchObject({ files: 3, leftOut: ['node_modules'] });
    fs.rmSync(at('node_modules'), { recursive: true });
    restored(copy.id);
    expect(fs.existsSync(at('node_modules'))).toBe(false);
    expect(saved({ settings: { ...UNDO_DEFAULTS, skip: [] } }).files).toBe(4);
  });

  it('an unchanged project keeps the copy it has; a small change stores only what changed', () => {
    for (let i = 0; i < 20; i++) put(`f${i}`, 'x'.repeat(1_000));
    const first = saved();
    const again = save();
    expect(again).toMatchObject({ ok: true, reused: true, copy: { id: first.id } });
    put('f3', 'y'.repeat(500));
    const next = saved();
    expect(next.id).not.toBe(first.id);
    expect(next.added).toBe(500);
    expect(diskUsed(state)).toBe(first.added + 500);
    for (const c of [next, first]) { restored(c.id); expect(read('f3')).toBe(c === next ? 'y'.repeat(500) : 'x'.repeat(1_000)); }
  });

  it('keeps the newest copies, and the bytes they still need', () => {
    put('same', 'stays'); put('n', '0');
    const settings = { ...UNDO_DEFAULTS, keep: 2 };
    const ids = [1, 2, 3].map((n) => { put('n', 'x'.repeat(n)); return saved({ settings, now: () => new Date(2026, 0, 1, 0, 0, n) }).id; });
    expect(listCopies(state).map((c) => c.id)).toEqual([ids[2]!, ids[1]!]);
    fs.rmSync(at('same'));
    restored(ids[1]!);
    expect([read('same'), read('n')]).toEqual(['stays', 'xx']);
  });

  it('stays inside the disk limit for all projects together, oldest first', () => {
    const other = path.join(home, 'work', 'other');
    fs.mkdirSync(other);
    fs.writeFileSync(path.join(other, 'big'), Buffer.alloc(7_000_000, 1));
    const settings = { ...UNDO_DEFAULTS, maxDiskMb: 10 };
    const old = saved({ root: other, settings, now: () => new Date(2026, 0, 1) });
    put('big', Buffer.alloc(7_000_000, 2));
    const mine = saved({ settings, now: () => new Date(2026, 0, 2) });
    expect(listCopies(state).map((c) => c.id)).toEqual([mine.id]);
    expect(planRestore(state, old.id)).toBeNull();
    expect(diskUsed(state)).toBeLessThanOrEqual(10 * 1024 * 1024);
    put('bigger', Buffer.alloc(11_000_000, 3));
    expect(save({ settings })).toEqual({ ok: false, code: 'too-large', reason: 'it needs 10 MB and the limit is 10 MB' });
    expect(listCopies(state).map((c) => c.id)).toEqual([mine.id]);
  });

  it('gives up at its time limit and leaves nothing half made', () => {
    put('a', 'a');
    expect(save({ budgetMs: 0 })).toMatchObject({ ok: false, code: 'too-slow' });
    expect(save({ budgetMs: 0.0001 })).toMatchObject({ ok: false, code: 'too-slow' });
    expect(listCopies(state)).toEqual([]);
    expect(diskUsed(state)).toBe(0);
  });

  it('never copies the home folder, a folder above it, or the copies themselves', () => {
    for (const root of [home, path.dirname(home), path.parse(home).root, state, undoDir(state)]) expect(save({ root })).toMatchObject({ ok: false, code: 'no-project' });
    expect(save({ root: path.join(home, 'not-there') })).toMatchObject({ ok: false, code: 'no-project' });
  });

  it('says when the git history is outside the project', () => {
    fs.rmSync(at('.git'), { recursive: true });
    put('.git', 'gitdir: /elsewhere\n');
    expect(saved().gitOutside).toBe(true);
  });

  it.skipIf(WINDOWS || process.getuid?.() === 0)('a file that cannot be read is counted, and the rest is copied', () => {
    put('ok', 'ok'); put('no', 'no', 0o000);
    expect(saved()).toMatchObject({ files: 3, unread: 1 });
  });

  it.skipIf(WINDOWS)('only the account can read the copies', () => {
    put('.env', 'K=1', 0o644);
    const copy = saved();
    const dir = projectDir(state, repo);
    expect([dir, path.join(dir, 'files', copy.id), path.join(dir, 'copies')].map((p) => fs.statSync(p).mode & 0o077)).toEqual([0, 0, 0]);
    for (const f of fs.readdirSync(path.join(dir, 'files', copy.id))) expect(fs.statSync(path.join(dir, 'files', copy.id, f)).mode & 0o777).toBe(0o600);
    expect(fs.statSync(path.join(dir, 'copies', `${copy.id}.json`)).mode & 0o777).toBe(0o600);
  });
});

describe('finding, clearing and locking', () => {
  it.skipIf(!WINDOWS)('finds an existing copy when the Windows drive letter has different casing', () => {
    put('old/keep.txt', 'kept');
    const copy = saved();
    const alternateRoot = copy.root.replace(/^[A-Za-z](?=:)/, (drive) =>
      drive === drive.toUpperCase() ? drive.toLowerCase() : drive.toUpperCase());
    expect(alternateRoot).not.toBe(copy.root);
    const manifest = path.join(projectDir(state, copy.root), 'copies', `${copy.id}.json`);
    const stored = JSON.parse(fs.readFileSync(manifest, 'utf8'));
    fs.writeFileSync(manifest, JSON.stringify({ ...stored, root: alternateRoot }));

    expect(listCopies(state, repo).map((entry) => entry.id)).toEqual([copy.id]);
    expect(listCopies(state, at('old')).map((entry) => entry.id)).toEqual([copy.id]);
    expect(listCopies(state, `${repo}-other`)).toEqual([]);
  });

  it('finds the copies of the innermost project from any folder in it', () => {
    put('sub/deep/x', 'x');
    const copy = saved();
    const inner = at('sub');
    expect(listCopies(state, at('sub/deep')).map((c) => c.id)).toEqual([copy.id]);
    const own = saved({ root: inner });
    expect(listCopies(state, at('sub/deep')).map((c) => c.id)).toEqual([own.id]);
    expect(listCopies(state, path.join(home, 'work'))).toEqual([]);
  });

  it('clears one project or all', () => {
    const other = path.join(home, 'work', 'other');
    fs.mkdirSync(other); fs.writeFileSync(path.join(other, 'x'), 'x');
    saved(); saved({ root: other });
    expect(clearCopies(state, repo)).toEqual({ removed: 1, busy: 0 });
    expect(listCopies(state).map((c) => c.root)).toEqual([other]);
    expect(clearCopies(state)).toEqual({ removed: 1, busy: 0 });
    expect(diskUsed(state)).toBe(0);
  });

  it('one process at a time; a lock its process left behind is taken over', () => {
    const dir = projectDir(state, repo);
    expect(withProjectLock(dir, 0, () => withProjectLock(dir, 0, () => 1))).toEqual({ value: null });
    expect(withProjectLock(dir, 0, () => save({ budgetMs: 200 }))).toMatchObject({ value: { ok: false, code: 'busy' } });
    const gone = Bun.spawnSync([process.execPath, '-e', '0']).pid;
    fs.writeFileSync(path.join(dir, 'lock'), String(gone));
    expect(save().ok).toBe(true);
    expect(fs.existsSync(path.join(dir, 'lock'))).toBe(false);
  });

  it('a copy that does not read is as if it were not there', () => {
    const copy = saved();
    fs.writeFileSync(path.join(projectDir(state, repo), 'copies', `${copy.id}.json`), '{');
    expect(listCopies(state)).toEqual([]);
    expect(restoreCopy(state, copy.id)).toBeNull();
    expect(restoreCopy(state, '../../../x')).toBeNull();
    expect(save().ok).toBe(true);
  });
});

describe('the settings', () => {
  it('this computer wins over the workspace, and a value that does not read is skipped', () => {
    expect(resolveUndoSettings(state)).toEqual(UNDO_DEFAULTS);
    expect(resolveUndoSettings(state, { keep: 3, enabled: false })).toMatchObject({ keep: 3, enabled: false, maxDiskMb: 5_120 });
    fs.mkdirSync(undoDir(state), { recursive: true });
    fs.writeFileSync(undoSettingsFile(state), JSON.stringify({ keep: 7, maxDiskMb: 'lots', enabled: true }));
    expect(resolveUndoSettings(state, { keep: 3, enabled: false, maxDiskMb: 100 })).toMatchObject({ keep: 7, enabled: true, maxDiskMb: 100 });
    fs.writeFileSync(undoSettingsFile(state), 'not json');
    expect(resolveUndoSettings(state, { keep: 3 }).keep).toBe(3);
  });
  it('git history can never be left out', () => {
    expect(undoSettingsFrom({ skip: ['.git', 'a/b', '..', 'out', 'out', 5], keep: 0, maxSeconds: 1.5 })).toEqual({ skip: ['out'] });
    for (const v of [null, [], 'x', 1]) expect(undoSettingsFrom(v)).toEqual({});
  });
});
