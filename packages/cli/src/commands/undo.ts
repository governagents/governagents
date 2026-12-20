/**
 * `governagents undo`: put a project back as it was before a risky command (`../undo/store.ts` keeps the copies).
 *
 *   undo [<copy>] [--only <path>] [--missing] [--dry-run] [--yes]   the newest copy of this project, or the one named
 *   undo list [--all] [--json]                                      the copies of this project, or of every project
 *   undo settings [--on|--off] [--keep N] [--max-disk GB] …         this computer's own choice; alone it shows them
 *   undo clear [--all] [--yes]                                      remove the copies
 *
 * A restore says first what it would do, and saves a copy of the project as it is now, so it can be undone as well.
 * Files the copy does not have always stay. Everything is on this computer: no account, no network.
 */
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { catalogEntry } from '@governagents/policy/commands';
import { userStateDir } from '../credentials/store';
import { terminalPrompt } from '../init/prompt';
import { clearCopies, diskUsed, isCopyId, listCopies, planRestore, restoreCopy, saveCopy, type ProjectCopy, type RestoreOptions, type RestorePlan } from '../undo/store';
import { isSkipName, readOwnUndoSettings, resolveUndoSettings, UNDO_BOUNDS, undoDir, undoSettingsFile, type UndoSettings, type UndoSettingsPatch } from '../undo/settings';
import { cachedWorkspaceUndoSettings } from '../undo/workspace';

export interface UndoDeps {
  stateDir: string;
  /** The folder the command runs in; null when it is gone. */
  cwd: string | null;
  write: (line: string) => void;
  warn: (line: string) => void;
  /** Asks the person; null when nobody can answer. */
  confirm: ((question: string, defaultYes: boolean) => Promise<boolean>) | null;
  now: () => Date;
  /** The workspace's settings as the hook last read them. */
  workspace: () => UndoSettingsPatch | null;
}

const COMMAND = 'governagents undo';
const num = (n: number): string => n.toLocaleString('en-US');
const files = (n: number): string => (n === 1 ? '1 file' : `${num(n)} files`);
const size = (bytes: number): string => (bytes >= 1e9 ? `${(bytes / 1e9).toFixed(1)} GB` : bytes >= 1e6 ? `${Math.round(bytes / 1e6)} MB` : `${Math.max(1, Math.round(bytes / 1e3))} KB`);
const when = (iso: string): string => new Date(iso).toLocaleString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const why = (c: ProjectCopy): string => (c.why.includes('restore') ? 'before an undo' : `before: ${c.why.map((id) => catalogEntry(id)?.title ?? id).join(', ') || 'a risky command'}`);
const some = (list: readonly string[]): string => `${list.slice(0, 3).join(', ')}${list.length > 3 ? ' and more' : ''}`;

/** The words after the command, or what is wrong with them. */
interface Args { words: string[]; flags: Set<string>; values: Map<string, string> }
const FLAGS = new Set(['--all', '--json', '--yes', '--missing', '--dry-run', '--on', '--off', '--reset']);
const VALUES = new Set(['--only', '--keep', '--max-disk', '--max-seconds', '--skip']);
function parse(argv: readonly string[]): Args | string {
  const out: Args = { words: [], flags: new Set(), values: new Map() };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    const eq = a.indexOf('=');
    const name = a.startsWith('--') && eq > 0 ? a.slice(0, eq) : a;
    if (VALUES.has(name)) {
      const value = name === a ? argv[++i] : a.slice(eq + 1);
      if (value === undefined || value === '') return `${name} needs a value`;
      out.values.set(name, value);
    } else if (FLAGS.has(a)) out.flags.add(a);
    else if (a.startsWith('-')) return `unknown option ${a}`;
    else out.words.push(a);
  }
  return out;
}

function plan(deps: UndoDeps, p: RestorePlan, opts: RestoreOptions): void {
  const c = p.copy;
  deps.write(`Copy ${c.id}, saved ${when(c.at)}, ${why(c)}`);
  deps.write(`Project: ${c.root}${opts.only ? `, only ${opts.only}` : ''}`);
  if (p.missing.length) deps.write(`  ${files(p.missing.length)} gone, to be put back: ${some(p.missing)}`);
  if (p.changed.length) deps.write(`  ${files(p.changed.length)} different now, to go back to how ${p.changed.length === 1 ? 'it was' : 'they were'}: ${some(p.changed)}`);
  if (p.newer) deps.write(`  ${files(p.newer)} newer than the copy, to stay as ${p.newer === 1 ? 'it is' : 'they are'}`);
  if (c.leftOut.length) deps.write(`  Not in the copy, because they can be made again: ${c.leftOut.join(', ')}`);
  if (c.unread) deps.write(`  Not in the copy, because ${c.unread === 1 ? 'it' : 'they'} could not be read: ${files(c.unread)}`);
  if (c.gitOutside) deps.write('  The git history of this project is kept outside its folder, so branches and commits are not in the copy.');
}

async function restore(args: Args, deps: UndoDeps): Promise<number> {
  const id = args.words[0];
  const opts: RestoreOptions = { ...(args.flags.has('--missing') ? { missingOnly: true } : {}) };
  let copy: ProjectCopy | undefined;
  if (id !== undefined) {
    copy = isCopyId(id) ? listCopies(deps.stateDir).find((c) => c.id === id) : undefined;
    if (!copy) { deps.warn(`There is no copy ${id}. See them all with: ${COMMAND} list --all`); return 1; }
  } else {
    if (deps.cwd === null) { deps.warn(`This folder is gone. Find its copy with: ${COMMAND} list --all`); return 1; }
    const here = listCopies(deps.stateDir, deps.cwd);
    copy = here.find((c) => !c.why.includes('restore')) ?? here[0];
    if (!copy) { deps.warn(`There is no copy of this project. A copy is saved before a command that can lose files. Copies of other projects: ${COMMAND} list --all`); return 1; }
  }
  const only = args.values.get('--only');
  if (only !== undefined) {
    // A path as the person sees it from here, or from the project's own folder.
    const from = deps.cwd !== null && within(deps.cwd, copy.root) ? deps.cwd : copy.root;
    const rel = path.relative(copy.root, path.resolve(from, only));
    if (rel.startsWith('..') || path.isAbsolute(rel)) { deps.warn(`${only} is not in this project: ${copy.root}`); return 1; }
    if (rel !== '') opts.only = rel.split(path.sep).join('/');
  }
  const p = planRestore(deps.stateDir, copy.id, opts);
  if (!p) { deps.warn(`Copy ${copy.id} could not be read.`); return 1; }
  const todo = p.missing.length + p.changed.length;
  if (args.flags.has('--json')) {
    deps.write(JSON.stringify({ copy: p.copy, missing: p.missing, changed: p.changed, newer: p.newer }));
    if (args.flags.has('--dry-run') || todo === 0) return 0;
  } else {
    plan(deps, p, opts);
    if (todo === 0) { deps.write(`Nothing to put back: the project already has everything in this copy. Other copies: ${COMMAND} list`); return 0; }
    if (args.flags.has('--dry-run')) return 0;
  }
  if (!args.flags.has('--yes')) {
    if (!deps.confirm) { deps.warn('Nothing was changed. Add --yes to put the files back without a question.'); return 1; }
    if (!(await deps.confirm('Put these files back? The project as it is now is copied first.', true))) { deps.write('Nothing was changed.'); return 0; }
  }
  // So this can be undone as well. One that cannot be made is said, and the person's own request still goes on.
  const settings = resolveUndoSettings(deps.stateDir, deps.workspace());
  const now = saveCopy({ stateDir: deps.stateDir, root: copy.root, why: ['restore'], settings: { ...settings, maxSeconds: UNDO_BOUNDS.maxSeconds.max }, hold: copy.id, now: deps.now });
  if (!now.ok && now.code !== 'no-project') {
    deps.warn(`The project as it is now could not be copied first (${now.reason}).`);
    if (p.changed.length && !args.flags.has('--yes') && deps.confirm && !(await deps.confirm(`Go on? ${files(p.changed.length)} will be replaced for good.`, false))) { deps.write('Nothing was changed.'); return 0; }
  }
  const r = restoreCopy(deps.stateDir, copy.id, opts);
  if (!r) { deps.warn(`Copy ${copy.id} could not be read.`); return 1; }
  if ('busy' in r) { deps.warn('Another copy of this project is being made. Try again in a moment.'); return 1; }
  const say = args.flags.has('--json') ? deps.warn : deps.write;
  say(`${files(r.restored)} ${r.restored === 1 ? 'is' : 'are'} back.${now.ok && now.copy.id !== copy.id ? ` To undo this: ${COMMAND} ${now.copy.id}` : ''}`);
  for (const f of r.failed.slice(0, 20)) deps.warn(`Not put back: ${f.path} (${f.reason})`);
  if (r.failed.length > 20) deps.warn(`And ${num(r.failed.length - 20)} more.`);
  return r.failed.length ? 1 : 0;
}

const within = (child: string, parent: string): boolean => { const r = path.relative(parent, child); return !r.startsWith('..') && !path.isAbsolute(r); };

function list(args: Args, deps: UndoDeps): number {
  const all = args.flags.has('--all') || deps.cwd === null;
  const copies = all ? listCopies(deps.stateDir) : listCopies(deps.stateDir, deps.cwd!);
  if (args.flags.has('--json')) { deps.write(JSON.stringify({ copies, diskBytes: diskUsed(deps.stateDir) })); return 0; }
  if (!copies.length) { deps.write(all ? 'There are no copies on this computer.' : `There is no copy of this project. Copies of other projects: ${COMMAND} list --all`); return 0; }
  let root = '';
  for (const c of copies.sort((a, b) => (a.root === b.root ? (a.id < b.id ? 1 : -1) : a.root < b.root ? -1 : 1))) {
    if (c.root !== root) { root = c.root; deps.write(root); }
    deps.write(`  ${c.id}  ${when(c.at)}  ${files(c.files)}, ${size(c.bytes)}  ${why(c)}`);
  }
  deps.write(`On disk: up to ${size(diskUsed(deps.stateDir))}. Put one back with: ${COMMAND} <copy>`);
  return 0;
}

function settings(args: Args, deps: UndoDeps): number {
  const next: UndoSettingsPatch = args.flags.has('--reset') ? {} : { ...readOwnUndoSettings(deps.stateDir) };
  const whole = (flag: string, bounds: { min: number; max: number }, unit: string): number | null | undefined => {
    const raw = args.values.get(flag);
    if (raw === undefined) return undefined;
    const n = Number(raw);
    if (!Number.isInteger(n) || n < bounds.min || n > bounds.max) { deps.warn(`${flag} must be a whole number from ${num(bounds.min)} to ${num(bounds.max)}${unit}`); return null; }
    return n;
  };
  if (args.flags.has('--on') && args.flags.has('--off')) { deps.warn('Use --on or --off, not both.'); return 1; }
  if (args.flags.has('--on')) next.enabled = true;
  if (args.flags.has('--off')) next.enabled = false;
  const keep = whole('--keep', UNDO_BOUNDS.keep, '');
  const seconds = whole('--max-seconds', UNDO_BOUNDS.maxSeconds, ' seconds');
  const disk = whole('--max-disk', { min: 1, max: UNDO_BOUNDS.maxDiskMb.max / 1024 }, ' GB');
  if (keep === null || seconds === null || disk === null) return 1;
  if (keep !== undefined) next.keep = keep;
  if (seconds !== undefined) next.maxSeconds = seconds;
  if (disk !== undefined) next.maxDiskMb = disk * 1024;
  const skip = args.values.get('--skip');
  if (skip !== undefined) {
    const names = skip === 'none' ? [] : skip.split(',').map((s) => s.trim()).filter(Boolean);
    const bad = names.find((n) => !isSkipName(n));
    if (bad) { deps.warn(`${bad} is not a folder name that can be left out`); return 1; }
    next.skip = names;
  }
  const changes = args.values.size > 0 || ['--on', '--off', '--reset'].some((f) => args.flags.has(f));
  if (changes) {
    const file = undoSettingsFile(deps.stateDir);
    if (Object.keys(next).length === 0) rmSync(file, { force: true });
    else { mkdirSync(undoDir(deps.stateDir), { recursive: true, mode: 0o700 }); writeFileSync(file, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 }); }
  }
  const s: UndoSettings = resolveUndoSettings(deps.stateDir, deps.workspace());
  if (args.flags.has('--json')) { deps.write(JSON.stringify(s)); return 0; }
  deps.write(s.enabled ? 'A copy of the project is saved before a command that can lose files.' : `Copies are off. Turn them on with: ${COMMAND} settings --on`);
  deps.write(`  Copies kept for each project: ${num(s.keep)}`);
  deps.write(`  Disk for all copies: ${size(s.maxDiskMb * 1024 * 1024)}, in use up to ${size(diskUsed(deps.stateDir))}`);
  deps.write(`  A copy may take: ${num(s.maxSeconds)} seconds`);
  deps.write(`  Folders left out: ${s.skip.length ? s.skip.join(', ') : 'none'}`);
  return 0;
}

async function clear(args: Args, deps: UndoDeps): Promise<number> {
  const all = args.flags.has('--all');
  if (!all && deps.cwd === null) { deps.warn(`This folder is gone. Remove every copy with: ${COMMAND} clear --all`); return 1; }
  const copies = all ? listCopies(deps.stateDir) : listCopies(deps.stateDir, deps.cwd!);
  if (!copies.length) { deps.write('There are no copies to remove.'); return 0; }
  if (!args.flags.has('--yes')) {
    const what = `${copies.length === 1 ? '1 copy' : `${num(copies.length)} copies`} of ${all ? 'every project' : copies[0]!.root}`;
    if (!deps.confirm) { deps.warn(`Nothing was removed. Add --yes to remove ${what}.`); return 1; }
    if (!(await deps.confirm(`Remove ${what}? They cannot be brought back.`, false))) { deps.write('Nothing was removed.'); return 0; }
  }
  const r = all ? clearCopies(deps.stateDir) : clearCopies(deps.stateDir, copies[0]!.root);
  deps.write(`${r.removed === 1 ? '1 copy' : `${num(r.removed)} copies`} removed.`);
  if (r.busy) { deps.warn('A copy is being made right now, so some are still there. Try again in a moment.'); return 1; }
  return 0;
}

export async function undo(argv: readonly string[], deps: UndoDeps): Promise<number | 'usage'> {
  const args = parse(argv);
  if (typeof args === 'string') { deps.warn(`${COMMAND}: ${args}`); return 'usage'; }
  const verb = args.words[0];
  if (verb === 'list' || verb === 'settings' || verb === 'clear') {
    if (args.words.length > 1) return 'usage';
    return verb === 'list' ? list(args, deps) : verb === 'settings' ? settings(args, deps) : clear(args, deps);
  }
  return args.words.length > 1 ? 'usage' : restore(args, deps);
}

export async function undoMain(argv: string[]): Promise<number | 'usage'> {
  const stateDir = userStateDir();
  let cwd: string | null = null;
  try { cwd = process.cwd(); } catch { cwd = null; }
  const prompt = process.stdin.isTTY ? terminalPrompt() : null;
  try {
    return await undo(argv, {
      stateDir,
      cwd,
      write: (l) => process.stdout.write(`${l}\n`),
      warn: (l) => process.stderr.write(`${l}\n`),
      confirm: prompt ? (q, d) => prompt.confirm(q, d) : null,
      now: () => new Date(),
      workspace: () => cachedWorkspaceUndoSettings(stateDir),
    });
  } finally { prompt?.close(); }
}
