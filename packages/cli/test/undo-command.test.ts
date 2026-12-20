/** `governagents undo` (`src/commands/undo.ts`): what it says, what it asks, and that nothing changes without a yes. */
import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { undo, type UndoDeps } from '../src/commands/undo';
import { listCopies, saveCopy } from '../src/undo/store';
import { UNDO_DEFAULTS, undoSettingsFile } from '../src/undo/settings';
import { cachedWorkspaceUndoSettings } from '../src/undo/workspace';

let home: string;
let state: string;
let repo: string;
let out: string[];
let asked: string[];
let answers: boolean[];
let clock: number;
beforeEach(() => {
  home = fs.realpathSync(fs.mkdtempSync(path.join(tmpdir(), 'ga-undo-cli-')));
  state = path.join(home, '.governagents');
  repo = path.join(home, 'app');
  fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
  fs.mkdirSync(path.join(repo, 'src'));
  fs.mkdirSync(state, { mode: 0o700 });
  fs.writeFileSync(path.join(repo, 'src', 'a.ts'), 'one');
  fs.writeFileSync(path.join(repo, 'b.txt'), 'b');
  out = []; asked = []; answers = []; clock = Date.UTC(2026, 0, 1);
});
afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

const now = () => new Date((clock += 1_000));
const copy = () => { const r = saveCopy({ stateDir: state, root: repo, why: ['fs.delete-recursive'], settings: { ...UNDO_DEFAULTS, maxSeconds: 60 }, now }); if (!r.ok) throw new Error(r.reason); return r.copy; };
const run = (args: string[], over: Partial<UndoDeps> = {}) => {
  out = [];
  return undo(args, { stateDir: state, cwd: repo, write: (l) => out.push(l), warn: (l) => out.push(`! ${l}`), confirm: async (q) => { asked.push(q); return answers.shift() ?? false; }, now, workspace: () => null, ...over });
};
const a = path.join('src', 'a.ts');
const file = (p: string) => fs.readFileSync(path.join(repo, p), 'utf8');

describe('putting a project back', () => {
  it('says first what it would do, and does nothing without a yes', async () => {
    const c = copy();
    fs.rmSync(path.join(repo, 'src'), { recursive: true });
    fs.writeFileSync(path.join(repo, 'b.txt'), 'changed');
    fs.writeFileSync(path.join(repo, 'new'), 'n');
    expect(await run([])).toBe(0);
    expect(out[0]).toContain(`Copy ${c.id}`);
    expect(out[0]).toContain('before: Recursive delete');
    expect(out.slice(1)).toEqual([`Project: ${repo}`, '  1 file gone, to be put back: src/a.ts', '  1 file different now, to go back to how it was: b.txt', '  1 file newer than the copy, to stay as it is', 'Nothing was changed.']);
    expect(asked).toEqual(['Put these files back? The project as it is now is copied first.']);
    expect(fs.existsSync(path.join(repo, 'src'))).toBe(false);
    expect(listCopies(state)).toHaveLength(1);
  });

  it('puts the files back on a yes, and that can be undone too', async () => {
    copy();
    fs.rmSync(path.join(repo, 'src'), { recursive: true });
    fs.writeFileSync(path.join(repo, 'b.txt'), 'changed');
    answers = [true];
    expect(await run([])).toBe(0);
    const last = out.at(-1)!;
    expect(last).toStartWith('2 files are back. To undo this: governagents undo ');
    expect([file(a), file('b.txt')]).toEqual(['one', 'b']);
    expect(await run([last.split(' ').at(-1)!, '--yes'])).toBe(0);
    expect(file('b.txt')).toBe('changed');
    // Without a name it is the copy made before the command, not the one an undo made.
    expect(await run(['--yes'])).toBe(0);
    expect(file('b.txt')).toBe('b');
  });

  it('nobody to answer: nothing happens unless --yes', async () => {
    copy();
    fs.rmSync(path.join(repo, 'b.txt'));
    expect(await run([], { confirm: null })).toBe(1);
    expect(out.at(-1)).toBe('! Nothing was changed. Add --yes to put the files back without a question.');
    expect(fs.existsSync(path.join(repo, 'b.txt'))).toBe(false);
    expect(await run(['--yes'], { confirm: null })).toBe(0);
    expect(file('b.txt')).toBe('b');
  });

  it('one file, named from the folder one is in; a path outside the project is refused', async () => {
    copy();
    fs.writeFileSync(path.join(repo, a), 'two');
    fs.rmSync(path.join(repo, 'b.txt'));
    expect(await run(['--only', 'a.ts', '--yes'], { cwd: path.join(repo, 'src') })).toBe(0);
    expect(file(a)).toBe('one');
    expect(fs.existsSync(path.join(repo, 'b.txt'))).toBe(false);
    expect(await run(['--only', '../../elsewhere', '--yes'])).toBe(1);
    expect(out[0]).toContain('is not in this project');
  });

  it('a project folder that is gone comes back by the name of its copy', async () => {
    const c = copy();
    fs.rmSync(repo, { recursive: true });
    expect(await run([], { cwd: null })).toBe(1);
    expect(out[0]).toContain('undo list --all');
    expect(await run(['list'], { cwd: null })).toBe(0);
    expect(out.join('\n')).toContain(c.id);
    expect(await run([c.id, '--yes'], { cwd: home })).toBe(0);
    expect([file(a), file('b.txt')]).toEqual(['one', 'b']);
  });

  it('nothing to do, no copy and an unknown copy are said plainly', async () => {
    expect(await run([])).toBe(1);
    expect(out[0]).toContain('There is no copy of this project.');
    copy();
    expect(await run([])).toBe(0);
    expect(out.at(-1)).toContain('Nothing to put back');
    expect(await run(['--dry-run', '--json'])).toBe(0);
    expect(JSON.parse(out[0]!)).toMatchObject({ missing: [], changed: [], newer: 0 });
    expect(await run(['20260101-000000-ffff'])).toBe(1);
    expect(await run(['one', 'two'])).toBe('usage');
    expect(await run(['--nope'])).toBe('usage');
    expect(await run(['--only'])).toBe('usage');
  });

  it('when the project of now cannot be copied first, it says so and asks again before it replaces anything', async () => {
    copy();
    fs.writeFileSync(path.join(repo, 'b.txt'), Buffer.alloc(11_000_000));
    const small = { workspace: () => ({ maxDiskMb: 10 }) };
    answers = [true, false];
    expect(await run([], small)).toBe(0);
    expect(asked.at(-1)).toBe('Go on? 1 file will be replaced for good.');
    expect(fs.statSync(path.join(repo, 'b.txt')).size).toBe(11_000_000);
    answers = [true, true];
    expect(await run([], small)).toBe(0);
    expect(file('b.txt')).toBe('b');
  });
});

describe('the settings and clearing', () => {
  it('shows them, changes them on this computer only, and names a wrong value', async () => {
    expect(await run(['settings', '--json'])).toBe(0);
    expect(JSON.parse(out[0]!)).toEqual({ ...UNDO_DEFAULTS });
    expect(await run(['settings', '--keep', '3', '--max-disk=2', '--skip', 'dist, out'])).toBe(0);
    expect(out.join('\n')).toContain('Folders left out: dist, out');
    expect(JSON.parse(fs.readFileSync(undoSettingsFile(state), 'utf8'))).toEqual({ keep: 3, maxDiskMb: 2048, skip: ['dist', 'out'] });
    expect(await run(['settings', '--off'])).toBe(0);
    expect(out[0]).toContain('Copies are off');
    for (const [args, says] of [[['--keep', '0'], '--keep must be a whole number from 1 to 1,000'], [['--skip', '.git'], '.git is not a folder name'], [['--on', '--off'], 'not both']] as const) {
      expect(await run(['settings', ...args])).toBe(1);
      expect(out[0]).toContain(says);
    }
    expect(await run(['settings', '--reset'])).toBe(0);
    expect(fs.existsSync(undoSettingsFile(state))).toBe(false);
  });

  it('reads the workspace\'s values from the newest profile the hook kept', () => {
    expect(cachedWorkspaceUndoSettings(state)).toBeNull();
    fs.mkdirSync(path.join(state, 'keys'));
    const put = (name: string, at: number, undoOf: unknown) => fs.writeFileSync(path.join(state, 'keys', name), JSON.stringify({ fetchedAt: at, profile: { undo: undoOf } }));
    put('local-profile.json', 1, { keep: 2 });
    put('local-profile.cursor.json', 2, { keep: 4, maxDiskMb: 'x' });
    fs.writeFileSync(path.join(state, 'keys', 'local-profile.codex.json'), '{');
    expect(cachedWorkspaceUndoSettings(state)).toEqual({ keep: 4 });
  });

  it('asks before it removes copies', async () => {
    copy();
    expect(await run(['clear'])).toBe(0);
    expect(asked.at(-1)).toBe(`Remove 1 copy of ${repo}? They cannot be brought back.`);
    expect(listCopies(state)).toHaveLength(1);
    expect(await run(['clear', '--all', '--yes'])).toBe(0);
    expect(listCopies(state)).toHaveLength(0);
  });
});
