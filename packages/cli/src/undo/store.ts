/**
 * Copies of a project folder, saved before a risky command and put back by `governagents undo`.
 *
 * Where: `undo/<project>/` in the state folder (`~/.governagents`), private to the account and never sent anywhere.
 *   copies/<id>.json    one copy: every folder, file and link it holds, with where each file's bytes are
 *   files/<id>/<n>      the bytes of the files that were new or changed when copy <id> was made
 *   usage.json          the bytes under files/
 * A file that has not changed since the copy before it is not copied again: the new copy points at the bytes already
 * there. So a second copy of a large project costs a look at each file and the space of what changed. On a file system
 * that can share blocks (APFS, Btrfs, XFS, ReFS) the first copy costs almost no space either.
 *
 * What a copy holds: everything in the project folder, `.git` and ignored files such as `.env` included, except the
 * folder names the settings leave out, git's own `*.lock` files, and what is not a file, a folder or a link. A file
 * that cannot be read is counted, and the copy says so. Files outside the project folder are never in it.
 *
 * Rules:
 *   - it never writes to the project while it makes a copy;
 *   - every failure is an answer with a reason, never an exception, and a failed copy removes what it had written;
 *   - it stops by itself at its time and disk limits, because the hook that calls it has to answer in time;
 *   - one process at a time works on a project's copies (`withProjectLock`).
 *
 * Part of the hook graph (`scripts/lint-hook-imports.mjs`): Node built-ins only.
 */
import { createHash, randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { undoDir, type UndoSettings } from './settings';

const { COPYFILE_EXCL, COPYFILE_FICLONE, COPYFILE_FICLONE_FORCE } = fs.constants;

export const COPY_VERSION = 1;
/** Free disk left alone when the bytes of a copy cannot be shared with the project. */
export const FREE_DISK_RESERVE = 1024 * 1024 * 1024;
const MB = 1024 * 1024;
const ID_RE = /^\d{8}-\d{6}-[0-9a-f]{4}$/;
export const isCopyId = (v: unknown): v is string => typeof v === 'string' && ID_RE.test(v);

/** `d` a folder, `f` a file, `l` a link. Paths are relative to the project, with `/`. */
export type CopyEntry =
  | { t: 'd'; p: string; m: number }
  | { t: 'l'; p: string; to: string }
  | { t: 'f'; p: string; m: number; s: number; /** Last change of the content and of the file, in ms, and its number. */ mt: number; ct: number; i: number; /** `<copy id>/<n>` under `files/`. */ at: string };

export interface ProjectCopy {
  v: typeof COPY_VERSION;
  id: string;
  /** When it was made (ISO), and when it was last found to be still the same as the project. */
  at: string;
  seenAt: string;
  root: string;
  /** Why: risk ids, or `restore` for the copy made before a restore. Never the command. */
  why: string[];
  files: number;
  bytes: number;
  /** Bytes this copy added on disk (before any sharing by the file system). */
  added: number;
  /** Names of the folders left out because the settings say so. */
  leftOut: string[];
  /** Files that could not be read, or that changed while they were copied. */
  unread: number;
  /** The project is a worktree or a submodule: its git history is kept outside the folder, so it is not in the copy. */
  gitOutside?: true;
}
interface StoredCopy extends ProjectCopy { entries: CopyEntry[] }

export type SaveResult = { ok: true; copy: ProjectCopy; /** Nothing had changed since this copy, so it was kept as the copy. */ reused: boolean } | { ok: false; code: SaveFailure; reason: string };
export type SaveFailure = 'no-project' | 'too-large' | 'no-space' | 'too-slow' | 'busy' | 'failed';

const reasonOf = (err: unknown): string => {
  const e = err as NodeJS.ErrnoException;
  return typeof e?.code === 'string' ? e.code : 'unexpected error';
};
const sizeText = (bytes: number): string => (bytes >= 1024 * MB ? `${(bytes / (1024 * MB)).toFixed(1)} GB` : `${Math.max(1, Math.round(bytes / MB))} MB`);

// ---------------------------------------------------------------------------
// Places
// ---------------------------------------------------------------------------

const projectKey = (root: string): string => `${path.basename(root).replace(/[^A-Za-z0-9._-]+/g, '-').slice(0, 40) || 'project'}-${createHash('sha256').update(root).digest('hex').slice(0, 16)}`;
export const projectDir = (stateDir: string, root: string): string => path.join(undoDir(stateDir), projectKey(root));
const copyFile = (dir: string, id: string): string => path.join(dir, 'copies', `${id}.json`);
const bytesFile = (dir: string, at: string): string => path.join(dir, 'files', ...at.split('/'));

function newId(now: Date): string {
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${now.getFullYear()}${p(now.getMonth() + 1)}${p(now.getDate())}-${p(now.getHours())}${p(now.getMinutes())}${p(now.getSeconds())}-${randomBytes(2).toString('hex')}`;
}

function readStored(dir: string, id: string): StoredCopy | null {
  if (!isCopyId(id)) return null;
  try {
    const c = JSON.parse(fs.readFileSync(copyFile(dir, id), 'utf8')) as StoredCopy;
    return c.v === COPY_VERSION && c.id === id && typeof c.root === 'string' && Array.isArray(c.entries) ? c : null;
  } catch { return null; }
}
const headOf = ({ entries: _entries, ...head }: StoredCopy): ProjectCopy => head;

function idsIn(dir: string): string[] {
  try { return fs.readdirSync(path.join(dir, 'copies')).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)).filter(isCopyId).sort().reverse(); } catch { return []; }
}

function writePrivate(file: string, text: string): void {
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

// ---------------------------------------------------------------------------
// One process at a time
// ---------------------------------------------------------------------------

const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch (err) { return (err as NodeJS.ErrnoException).code === 'EPERM'; } };
const pause = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };

/** Run `fn` as the only process on this project's copies; null when another one holds them past `waitMs`. */
export function withProjectLock<T>(dir: string, waitMs: number, fn: () => T): { value: T } | null {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const lock = path.join(dir, 'lock');
  const until = Date.now() + waitMs;
  for (;;) {
    try { fs.writeFileSync(lock, String(process.pid), { flag: 'wx', mode: 0o600 }); break; } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
      let stale = false;
      try {
        const pid = Number(fs.readFileSync(lock, 'utf8'));
        // An empty file is one another process is just writing; after a few seconds it is one that stopped there.
        stale = pid > 0 ? !alive(pid) : Date.now() - fs.statSync(lock).mtimeMs > 5_000;
      } catch { stale = false; }
      if (stale) { try { fs.unlinkSync(lock); } catch { /* another process took it over */ } continue; }
      if (Date.now() >= until) return null;
      pause(50);
    }
  }
  try { return { value: fn() }; } finally { try { fs.unlinkSync(lock); } catch { /* already gone */ } }
}

// ---------------------------------------------------------------------------
// Looking at the project
// ---------------------------------------------------------------------------

class Stop extends Error { constructor(readonly code: SaveFailure, message: string) { super(message); } }

interface Seen { entries: Array<Exclude<CopyEntry, { t: 'f' }> | Omit<Extract<CopyEntry, { t: 'f' }>, 'at'>>; leftOut: Set<string>; unread: number }

function look(root: string, skip: ReadonlySet<string>, tick: () => void): Seen {
  const seen: Seen = { entries: [], leftOut: new Set(), unread: 0 };
  const walk = (rel: string, inGit: boolean): void => {
    let list: fs.Dirent[];
    try { list = fs.readdirSync(rel === '' ? root : path.join(root, rel), { withFileTypes: true }); } catch (err) {
      if (rel === '') throw err;
      seen.unread += 1;
      return;
    }
    for (const e of list) {
      tick();
      const p = rel === '' ? e.name : `${rel}/${e.name}`;
      const git = inGit || (rel === '' && e.name === '.git');
      try {
        if (e.isSymbolicLink()) { seen.entries.push({ t: 'l', p, to: fs.readlinkSync(path.join(root, p)) }); continue; }
        if (e.isDirectory()) {
          if (!inGit && skip.has(e.name)) { seen.leftOut.add(e.name); continue; }
          seen.entries.push({ t: 'd', p, m: fs.lstatSync(path.join(root, p)).mode & 0o7777 });
          walk(p, git);
          continue;
        }
        if (!e.isFile() || (inGit && e.name.endsWith('.lock'))) continue;
        const s = fs.lstatSync(path.join(root, p));
        seen.entries.push({ t: 'f', p, m: s.mode & 0o7777, s: s.size, mt: s.mtimeMs, ct: s.ctimeMs, i: s.ino });
      } catch { seen.unread += 1; }
    }
  };
  walk('', false);
  return seen;
}

/** Not a folder to copy whole: the root of the disk, the home folder or a folder above it, or the state folder's own. */
export function notAProject(root: string, stateDir: string): boolean {
  const home = path.dirname(stateDir);
  const within = (child: string, parent: string): boolean => { const r = path.relative(parent, child); return r === '' || (!r.startsWith('..') && !path.isAbsolute(r)); };
  return path.dirname(root) === root || within(home, root) || within(root, stateDir);
}

// ---------------------------------------------------------------------------
// Saving
// ---------------------------------------------------------------------------

export interface SaveInput {
  stateDir: string;
  /** The project folder, absolute. */
  root: string;
  why: readonly string[];
  settings: UndoSettings;
  /** At most this long, beside the setting's own limit. */
  budgetMs?: number;
  /** A copy that must not be removed to make room (the one being restored). */
  hold?: string;
  now?: () => Date;
}

/** Save a copy of the project, or keep the last one when nothing changed since. Never throws. */
export function saveCopy(input: SaveInput): SaveResult {
  const { stateDir, settings } = input;
  const started = performance.now();
  const budget = Math.min(settings.maxSeconds * 1_000, input.budgetMs ?? Number.POSITIVE_INFINITY);
  const tooSlow = () => new Stop('too-slow', `it took longer than ${Math.max(1, Math.round(budget / 1_000))} seconds`);
  const tick = (): void => { if (performance.now() - started > budget) throw tooSlow(); };
  let root: string;
  try {
    root = fs.realpathSync(input.root);
    if (!fs.statSync(root).isDirectory()) throw new Error();
  } catch { return { ok: false, code: 'no-project', reason: 'the project folder could not be read' }; }
  if (notAProject(root, realOr(stateDir))) return { ok: false, code: 'no-project', reason: 'this is your home folder or the whole disk, not a project folder' };
  const dir = projectDir(stateDir, root);
  try {
    if (budget <= 0) throw tooSlow();
    // Removing old copies also takes time; late in the budget it is left for the next copy.
    const late = (): boolean => performance.now() - started > budget * 0.7;
    const held = withProjectLock(dir, Math.min(budget / 2, 3_000), () => save(dir, root, input, tick, late));
    if (!held) return { ok: false, code: 'busy', reason: 'another copy of this project was being made' };
    // The limit is for every project together, so make room once this project's own lock is free.
    makeRoom(stateDir, settings.maxDiskMb * MB, dir, [held.value.copy.id, input.hold], late);
    return held.value;
  } catch (err) {
    if (err instanceof Stop) return { ok: false, code: err.code, reason: err.message };
    if ((err as NodeJS.ErrnoException)?.code === 'ENOSPC') return { ok: false, code: 'no-space', reason: 'the disk is full' };
    return { ok: false, code: 'failed', reason: `the copy could not be written (${reasonOf(err)})` };
  }
}

const realOr = (p: string): string => { try { return fs.realpathSync(p); } catch { return p; } };

function save(dir: string, root: string, input: SaveInput, tick: () => void, late: () => boolean): Extract<SaveResult, { ok: true }> {
  const { settings } = input;
  const seen = look(root, new Set(settings.skip), tick);
  const ids = idsIn(dir);
  const last = ids.length ? readStored(dir, ids[0]!) : null;
  const before = new Map<string, Extract<CopyEntry, { t: 'f' }>>();
  for (const e of last?.entries ?? []) if (e.t === 'f') before.set(e.p, e);

  // What is already there, and what has to be copied.
  const entries: CopyEntry[] = [];
  const fresh: Array<Omit<Extract<CopyEntry, { t: 'f' }>, 'at'>> = [];
  let bytes = 0;
  let files = 0;
  let needed = 0;
  for (const e of seen.entries) {
    if (e.t !== 'f') { entries.push(e); continue; }
    files += 1;
    bytes += e.s;
    const b = before.get(e.p);
    if (b && b.s === e.s && b.mt === e.mt && b.ct === e.ct && b.i === e.i) entries.push({ ...e, at: b.at });
    else { fresh.push(e); needed += e.s; }
  }
  const leftOut = [...seen.leftOut].sort();
  const at = (input.now?.() ?? new Date());
  if (last && fresh.length === 0 && last.unread === seen.unread && entries.length === last.entries.length && sameShape(entries, last.entries) && last.leftOut.join('/') === leftOut.join('/')) {
    const kept: StoredCopy = { ...last, seenAt: at.toISOString() };
    writePrivate(copyFile(dir, last.id), JSON.stringify(kept));
    return { ok: true, copy: headOf(kept), reused: true };
  }
  const limit = settings.maxDiskMb * MB;
  if (needed > limit) throw new Stop('too-large', `it needs ${sizeText(needed)} and the limit is ${sizeText(limit)}`);

  const id = newId(at);
  const into = path.join(dir, 'files', id);
  fs.mkdirSync(into, { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(dir, 'copies'), { recursive: true, mode: 0o700 });
  let unread = seen.unread;
  let added = 0;
  try {
    let shares: boolean | null = null;
    for (const [n, e] of fresh.entries()) {
      tick();
      const from = path.join(root, e.p);
      const to = path.join(into, String(n));
      if (shares !== true) {
        // Where the file system shares blocks, a copy needs no room of its own; elsewhere leave the disk some.
        if (shares === null) shares = canShare(from, to);
        if (!shares && n === 0) {
          const s = fs.statfsSync(dir);
          if (needed + FREE_DISK_RESERVE > s.bavail * s.bsize) throw new Stop('no-space', `it needs ${sizeText(needed)} and the disk is almost full`);
        }
      }
      try {
        if (!(shares && n === 0)) copyBytes(from, to, e.s, shares === true, tick);
        // A file written to while it was copied is not the file that was seen.
        const s = fs.lstatSync(from);
        if (s.size !== e.s || s.mtimeMs !== e.mt) {
          e.s = s.size; e.mt = s.mtimeMs; e.ct = s.ctimeMs; e.i = s.ino;
          fs.rmSync(to, { force: true });
          copyBytes(from, to, s.size, shares === true, tick);
          if (fs.lstatSync(from).mtimeMs !== e.mt) unread += 1;
        }
        fs.chmodSync(to, 0o600);
        added += e.s;
        entries.push({ ...e, at: `${id}/${n}` });
      } catch (err) {
        if (err instanceof Stop || (err as NodeJS.ErrnoException).code === 'ENOSPC') throw err;
        fs.rmSync(to, { force: true });
        unread += 1;
      }
    }
    const copy: StoredCopy = { v: COPY_VERSION, id, at: at.toISOString(), seenAt: at.toISOString(), root, why: [...input.why], files, bytes, added, leftOut, unread, ...(gitIsOutside(root) ? { gitOutside: true as const } : {}), entries };
    writePrivate(copyFile(dir, id), JSON.stringify(copy));
    writeUsage(dir, usageOf(dir) + added);
    const gone = idsIn(dir).filter((x) => x !== id && x !== input.hold).slice(Math.max(0, settings.keep - 1));
    if (gone.length && !late()) removeCopies(dir, gone);
    return { ok: true, copy: headOf(copy), reused: false };
  } catch (err) {
    try { fs.rmSync(into, { recursive: true, force: true }); } catch { /* swept by the next clean up */ }
    throw err;
  }
}

const CHUNK = 8 * MB;
/** Copy one file. A large one whose blocks cannot be shared is copied in pieces, so the time limit holds in the middle of it. */
function copyBytes(from: string, to: string, size: number, shares: boolean, tick: () => void): void {
  if (shares || size <= CHUNK) { fs.copyFileSync(from, to, COPYFILE_EXCL | COPYFILE_FICLONE); return; }
  const a = fs.openSync(from, 'r');
  try {
    const b = fs.openSync(to, 'wx', 0o600);
    try {
      const buf = Buffer.allocUnsafe(CHUNK);
      for (let n = fs.readSync(a, buf, 0, CHUNK, null); n > 0; n = fs.readSync(a, buf, 0, CHUNK, null)) {
        for (let w = 0; w < n;) w += fs.writeSync(b, buf, w, n - w);
        tick();
      }
    } finally { fs.closeSync(b); }
  } finally { fs.closeSync(a); }
}

/** Copy the first file by sharing its blocks, to learn whether this file system can. */
function canShare(from: string, to: string): boolean {
  try { fs.copyFileSync(from, to, COPYFILE_EXCL | COPYFILE_FICLONE_FORCE); return true; } catch { try { fs.rmSync(to, { force: true }); } catch { /* not there */ } return false; }
}

function gitIsOutside(root: string): boolean { try { return fs.lstatSync(path.join(root, '.git')).isFile(); } catch { return false; } }

function sameShape(a: readonly CopyEntry[], b: readonly CopyEntry[]): boolean {
  const key = (e: CopyEntry): string => (e.t === 'f' ? `f${e.p}\0${e.m}` : e.t === 'd' ? `d${e.p}\0${e.m}` : `l${e.p}\0${e.to}`);
  const have = new Set(b.map(key));
  return a.every((e) => have.has(key(e)));
}

// ---------------------------------------------------------------------------
// Room on the disk
// ---------------------------------------------------------------------------

const usageFile = (dir: string): string => path.join(dir, 'usage.json');
function usageOf(dir: string): number {
  try { const n = (JSON.parse(fs.readFileSync(usageFile(dir), 'utf8')) as { bytes?: unknown }).bytes; return typeof n === 'number' && n >= 0 ? n : 0; } catch { return 0; }
}
const writeUsage = (dir: string, bytes: number): void => writePrivate(usageFile(dir), JSON.stringify({ bytes }));

/** Remove copies and every file no copy needs any more (the caller holds the lock). */
function removeCopies(dir: string, ids: readonly string[]): void {
  for (const id of ids) fs.rmSync(copyFile(dir, id), { force: true });
  const needed = new Map<string, Map<string, number>>();
  for (const id of idsIn(dir)) {
    for (const e of readStored(dir, id)?.entries ?? []) {
      if (e.t !== 'f') continue;
      const [from, n] = e.at.split('/') as [string, string];
      let set = needed.get(from);
      if (!set) needed.set(from, set = new Map());
      set.set(n, e.s);
    }
  }
  let bytes = 0;
  for (const set of needed.values()) for (const s of set.values()) bytes += s;
  const base = path.join(dir, 'files');
  for (const from of fs.existsSync(base) ? fs.readdirSync(base) : []) {
    const set = needed.get(from);
    if (!set) { fs.rmSync(path.join(base, from), { recursive: true, force: true }); continue; }
    for (const n of fs.readdirSync(path.join(base, from))) if (!set.has(n)) fs.rmSync(path.join(base, from, n), { force: true });
  }
  writeUsage(dir, bytes);
}

const projectDirs = (stateDir: string): string[] => {
  const base = undoDir(stateDir);
  try { return fs.readdirSync(base, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => path.join(base, e.name)); } catch { return []; }
};

/** Remove the oldest copies, of any project, until the limit holds; the copies in `hold` stay. Never throws. */
function makeRoom(stateDir: string, limit: number, own: string, hold: ReadonlyArray<string | undefined>, late: () => boolean): void {
  try {
    const dirs = projectDirs(stateDir);
    let used = dirs.reduce((n, d) => n + usageOf(d), 0);
    if (used <= limit) return;
    // The ids start with the time, so they sort by age across projects.
    const all = dirs.flatMap((d) => idsIn(d).map((id) => ({ d, id }))).filter((x) => !(x.d === own && hold.includes(x.id))).sort((a, b) => (a.id < b.id ? -1 : 1));
    for (const { d, id } of all) {
      if (used <= limit || late()) return;
      const was = usageOf(d);
      if (withProjectLock(d, 0, () => removeCopies(d, [id]))) used += usageOf(d) - was;
    }
  } catch { /* the next copy tries again */ }
}

/** What the copies of every project use on disk, in bytes (before any sharing by the file system). */
export const diskUsed = (stateDir: string): number => projectDirs(stateDir).reduce((n, d) => n + usageOf(d), 0);

/** Remove every copy of one project, or of all. The number of copies removed. */
export function clearCopies(stateDir: string, root?: string): { removed: number; busy: number } {
  let removed = 0;
  let busy = 0;
  for (const d of root === undefined ? projectDirs(stateDir) : [projectDir(stateDir, realOr(root))]) {
    if (!fs.existsSync(d)) continue;
    const ids = idsIn(d);
    if (withProjectLock(d, 3_000, () => { fs.rmSync(path.join(d, 'copies'), { recursive: true, force: true }); fs.rmSync(path.join(d, 'files'), { recursive: true, force: true }); fs.rmSync(usageFile(d), { force: true }); })) {
      removed += ids.length;
      try { fs.rmdirSync(d); } catch { /* another process began a copy */ }
    } else busy += 1;
  }
  return { removed, busy };
}

// ---------------------------------------------------------------------------
// Finding a copy
// ---------------------------------------------------------------------------

/** Windows identifies a drive independently of letter case. Keep the casing of directory names. */
function undoLookupPath(p: string): string {
  return process.platform === 'win32' ? p.replace(/^[A-Z](?=:)/, (drive) => drive.toLowerCase()) : p;
}

/** The copies, newest first: of one project (the folder itself or any folder in it), or of all. */
export function listCopies(stateDir: string, folder?: string): ProjectCopy[] {
  const all = projectDirs(stateDir).flatMap((d) => idsIn(d).map((id) => readStored(d, id)).filter((c): c is StoredCopy => c !== null).map(headOf));
  all.sort((a, b) => (a.id < b.id ? 1 : -1));
  if (folder === undefined) return all;
  const here = undoLookupPath(realOr(path.resolve(folder)));
  // The innermost project that holds the folder.
  const root = all.map((c) => undoLookupPath(c.root)).filter((r) => here === r || here.startsWith(r.endsWith(path.sep) ? r : r + path.sep)).sort((a, b) => b.length - a.length)[0];
  return root === undefined ? [] : all.filter((c) => undoLookupPath(c.root) === root);
}

function findStored(stateDir: string, id: string): { dir: string; copy: StoredCopy } | null {
  for (const dir of projectDirs(stateDir)) { const copy = readStored(dir, id); if (copy) return { dir, copy }; }
  return null;
}

// ---------------------------------------------------------------------------
// Restoring
// ---------------------------------------------------------------------------

export interface RestorePlan {
  copy: ProjectCopy;
  /** Files and links in the copy that are gone from the project. */
  missing: string[];
  /** Files and links that are different now. */
  changed: string[];
  /** Files in the project that the copy does not have: they stay. */
  newer: number;
}
export interface RestoreOptions { /** Only this file or folder, relative to the project. */ only?: string; /** Only what is gone; changed files stay as they are. */ missingOnly?: boolean }
export interface RestoreResult { restored: number; failed: Array<{ path: string; reason: string }> }

const inside = (p: string, only: string | undefined): boolean => only === undefined || only === '' || p === only || p.startsWith(`${only}/`);

function differs(root: string, dir: string, e: Exclude<CopyEntry, { t: 'd' }>): 'missing' | 'changed' | null {
  const full = path.join(root, e.p);
  let s: fs.Stats;
  try { s = fs.lstatSync(full); } catch { return 'missing'; }
  if (e.t === 'l') { try { return s.isSymbolicLink() && fs.readlinkSync(full) === e.to ? null : 'changed'; } catch { return 'changed'; } }
  if (!s.isFile() || s.size !== e.s) return 'changed';
  if (process.platform !== 'win32' && (s.mode & 0o7777) !== e.m) return 'changed';
  if (s.mtimeMs === e.mt && s.ctimeMs === e.ct) return null;
  try { return fs.readFileSync(full).equals(fs.readFileSync(bytesFile(dir, e.at))) ? null : 'changed'; } catch { return 'changed'; }
}

/** What putting this copy back would do; null when there is no such copy. Writes nothing. */
export function planRestore(stateDir: string, id: string, opts: RestoreOptions = {}): RestorePlan | null {
  const found = findStored(stateDir, id);
  if (!found) return null;
  const { dir, copy } = found;
  const missing: string[] = [];
  const changed: string[] = [];
  const known = new Set<string>();
  for (const e of copy.entries) {
    known.add(e.p);
    if (e.t === 'd' || !inside(e.p, opts.only)) continue;
    const d = differs(copy.root, dir, e);
    if (d === 'missing') missing.push(e.p);
    else if (d === 'changed' && !opts.missingOnly) changed.push(e.p);
  }
  let newer = 0;
  try { for (const e of look(copy.root, new Set(copy.leftOut), () => {}).entries) if (e.t !== 'd' && !known.has(e.p) && !e.p.startsWith('.git/') && inside(e.p, opts.only)) newer += 1; } catch { /* the folder itself is gone */ }
  return { copy: headOf(copy), missing, changed, newer };
}

/**
 * Put a copy back. Files the copy does not have stay where they are. Each file is written beside its place and then
 * moved there, so a file is never half written. Call `saveCopy` first (with `hold`), so a restore can be undone too.
 */
export function restoreCopy(stateDir: string, id: string, opts: RestoreOptions = {}): RestoreResult | { busy: true } | null {
  const found = findStored(stateDir, id);
  if (!found) return null;
  const { dir, copy } = found;
  const done = withProjectLock(dir, 10_000, (): RestoreResult => {
    const failed: RestoreResult['failed'] = [];
    let restored = 0;
    const folders = copy.entries.filter((e): e is Extract<CopyEntry, { t: 'd' }> => e.t === 'd' && (inside(e.p, opts.only) || (opts.only ?? '').startsWith(`${e.p}/`)));
    fs.mkdirSync(copy.root, { recursive: true });
    const made: typeof folders = [];
    // A folder that is something else now (a link, say) and stays that way: nothing is written through it.
    const closed = new Set<string>();
    const isClosed = (p: string): boolean => { for (let i = p.lastIndexOf('/'); i > 0; i = p.lastIndexOf('/', i - 1)) if (closed.has(p.slice(0, i))) return true; return false; };
    // A parent always comes before what is in it.
    for (const e of folders) {
      const full = path.join(copy.root, e.p);
      if (isClosed(e.p)) { closed.add(e.p); continue; }
      try {
        const s = lstatOr(full);
        if (s?.isDirectory()) continue;
        if (s) { if (opts.missingOnly) { closed.add(e.p); continue; } fs.unlinkSync(full); }
        fs.mkdirSync(full);
        made.push(e);
      } catch (err) { closed.add(e.p); failed.push({ path: e.p, reason: reasonOf(err) }); }
    }
    for (const [n, e] of copy.entries.entries()) {
      if (e.t === 'd' || !inside(e.p, opts.only) || isClosed(e.p)) continue;
      const d = differs(copy.root, dir, e);
      if (d === null || (d === 'changed' && opts.missingOnly)) continue;
      const full = path.join(copy.root, e.p);
      const tmp = path.join(path.dirname(full), `.governagents-undo-${process.pid}-${n}`);
      try {
        if (lstatOr(full)?.isDirectory()) { fs.rmdirSync(full); }
        if (e.t === 'l') { fs.symlinkSync(e.to, tmp); }
        else {
          fs.copyFileSync(bytesFile(dir, e.at), tmp, COPYFILE_EXCL | COPYFILE_FICLONE);
          fs.chmodSync(tmp, e.m);
          fs.utimesSync(tmp, new Date(), new Date(e.mt));
          // Windows does not replace a read-only file.
          if (process.platform === 'win32' && d === 'changed') { try { fs.chmodSync(full, 0o666); } catch { /* the move says why */ } }
        }
        fs.renameSync(tmp, full);
        restored += 1;
      } catch (err) {
        fs.rmSync(tmp, { force: true });
        const code = reasonOf(err);
        failed.push({ path: e.p, reason: code === 'ENOTEMPTY' ? 'a folder with files is there now' : code });
      }
    }
    // Last, because a read-only folder would refuse its own files.
    for (const e of made.reverse()) { try { fs.chmodSync(path.join(copy.root, e.p), e.m); } catch { /* the files are back */ } }
    return { restored, failed };
  });
  return done ? done.value : { busy: true };
}

const lstatOr = (p: string): fs.Stats | null => { try { return fs.lstatSync(p); } catch { return null; } };
