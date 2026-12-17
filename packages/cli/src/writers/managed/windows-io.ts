/**
 * The managed writers' file calls on Windows: `ManagedIo` (`./common.ts`) over the elevated calls
 * (`../../managed/windows-elevated.ts`), so 5.7.2's writers (the JSON merge, the backup index, the TOML block) write the
 * runtimes' managed files on Windows unchanged.
 *
 * A standard user can create `C:\ProgramData\Cursor` or `C:\ProgramData\GitHub\Copilot\policy.d`, or a junction at any
 * part of those paths, before the install, and a stray file in `policy.d` is a hook that runs. So, for every folder
 * between the known folder (`FOLDERID_ProgramFiles`, `FOLDERID_ProgramData`, trusted as it is) and a managed file:
 *
 *   - a link (junction, symbolic link or mount point) is removed itself, never followed, and reported;
 *   - a missing folder is created fresh (`CreateDirectoryW` with the protected `RUNTIME_DIR_SDDL`);
 *   - a file where a folder belongs is moved to the quarantine folder;
 *   - a real folder that fails the administrator-only check (`adminOnlyProblem`: only SYSTEM, Administrators and
 *     TrustedInstaller hold a write right, and one of them owns it) gets `BUILTIN\Administrators` as its owner and the
 *     protected DACL set on the folder itself; then every file in it that the managed install did not write (its bytes
 *     are not what a backup index records us writing there), every reparse point and every file with a link count
 *     above 1 is moved to `<ProgramData>\GovernAgents\quarantine\` and listed (`found.quarantined`, and
 *     `quarantine.json`, which `doctor` reads as the developer). It is not kept in place, because a user who owns a
 *     file keeps `WRITE_DAC` on it;
 *   - a folder that passes keeps its DACL (an administrator's own `C:\Program Files\ClaudeCode`, say).
 *
 * A managed file is read as absent while the next `prepare` would move it to the quarantine (a link, a file with more
 * than one link, or a file we did not write in a folder that fails the check), so a plan never merges our entries into
 * a file a user planted. Files are written by the `writeFile` (a temporary file created with `RUNTIME_FILE_SDDL`,
 * its final path checked with `GetFinalPathNameByHandleW`, then moved over the target), readable by every account and
 * writable by administrators only. The backups go to `<ProgramData>\GovernAgents\backups\<runtime>\` and the locks to
 * `…\locks\`, both for SYSTEM and Administrators only. Bytes are kept as they are (a byte-order mark, CRLF).
 *
 * Pure over the injected calls; the tests use the fake Windows machine. Open source (`packages/cli`).
 */
import { createHash } from 'node:crypto';
import * as nodePath from 'node:path';
import { adminOnlyProblem, parseSddl } from '../../platform/windows-acl';
import { FILE_ATTRIBUTE, type Win32, type Win32FileInfo } from '../../platform/windows';
import { isUnderWindowsPath, sameWindowsPath, windowsPathKey } from '../../platform/windows-paths';
import type { WindowsKnownRoots } from '../../platform/windows-managed-table';
import { dosPath, type ElevatedApi, type ElevatedFs } from '../../managed/windows-elevated';
import { PRIVATE_DIR_SDDL, PUBLIC_FILE_SDDL, QUARANTINE_DIR_SDDL, RUNTIME_DIR_SDDL, RUNTIME_FILE_SDDL, SECRET_FILE_SDDL, type WindowsManagedLayout } from '../../managed/windows-layout';
import { BackupStore, WriterError } from '../common';
import type { WriterFs } from '../fs';
import type { VerifyCheck } from '../types';
import type { ManagedIndex, ManagedIo, ManagedStoreHandle, OwnershipProblem, SystemFile } from './common';

const W = nodePath.win32;
const MAX_FILE = 16 * 1024 * 1024;
const LOCK_WAIT_MS = 30_000;
const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
const REINSTALL = 'run governagents install --managed again, elevated (it re-secures the folder and moves stray files to the quarantine folder)';

/** One thing moved to the quarantine folder. */
export interface QuarantineEntry {
  from: string;
  to: string;
  at: string;
  why: string;
}

/** `<ProgramData>\GovernAgents\quarantine.json`: what the managed install moved to the quarantine folder (paths only). */
export interface QuarantineRecord {
  version: 1;
  entries: QuarantineEntry[];
}

export function parseQuarantineRecord(text: string | null): QuarantineRecord | null {
  if (!text) return null;
  try {
    const v = JSON.parse(text.replace(/^\uFEFF/, '')) as Partial<QuarantineRecord>;
    if (v?.version !== 1 || !Array.isArray(v.entries)) return null;
    return { version: 1, entries: v.entries.filter((e): e is QuarantineEntry => Boolean(e) && typeof e.from === 'string' && typeof e.to === 'string' && typeof e.why === 'string' && typeof e.at === 'string') };
  } catch { return null; }
}

export interface WindowsManagedIoOptions {
  win32: Win32;
  api: ElevatedApi;
  fs: ElevatedFs;
  layout: WindowsManagedLayout;
  roots: WindowsKnownRoots;
  now: () => Date;
  random: () => string;
}

type Kind = 'missing' | 'link' | 'dir' | 'file';
const kindOf = (i: Win32FileInfo | null): Kind => (i === null ? 'missing' : (i.attributes & FILE_ATTRIBUTE.REPARSE_POINT) !== 0 ? 'link' : (i.attributes & FILE_ATTRIBUTE.DIRECTORY) !== 0 ? 'dir' : 'file');
const stamp = (d: Date) => d.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');

/** The managed writers' file calls on this Windows machine. */
export function windowsManagedIo(o: WindowsManagedIoOptions): ManagedIo {
  const { win32: w, api, fs, layout } = o;
  const found: ManagedIo['found'] = { removedLinks: fs.report.removedLinks, resecured: [], created: [], quarantined: [] };

  const rootOf = (p: string): string => {
    for (const r of [o.roots.programFiles, o.roots.programData]) if (isUnderWindowsPath(p, r) && !sameWindowsPath(p, r)) return r;
    throw new WriterError('unsupported', `${p} is not under Program Files or ProgramData (the known folders): a managed install writes nowhere else`);
  };
  /** The folders between the known folder (left out: it is trusted as it is) and `p`'s own folder, outermost first. */
  const chain = (p: string): string[] => {
    const root = rootOf(p);
    const out: string[] = [];
    for (let d = W.dirname(p); !sameWindowsPath(d, root) && W.dirname(d) !== d; d = W.dirname(d)) out.unshift(d);
    return out;
  };

  /** Every applied hash a backup index records for a path (what the managed install last wrote there). */
  const appliedHashes = (p: string): Set<string> => {
    const out = new Set<string>();
    const key = windowsPathKey(p);
    for (const name of fs.list(layout.backupsDir)) {
      const bytes = (() => { try { return fs.readFile(W.join(layout.backupsDir, name, 'index.json'), MAX_FILE, { secret: true }); } catch { return null; } })();
      if (!(bytes instanceof Uint8Array)) continue;
      try {
        const index = JSON.parse(Buffer.from(bytes).toString('utf8')) as ManagedIndex;
        for (const e of Object.values(index.entries ?? {})) if (windowsPathKey(e.path) === key && e.applied?.sha256) out.add(e.applied.sha256);
      } catch { /* an index we cannot read vouches for nothing */ }
    }
    return out;
  };
  const ours = (p: string, bytes: Uint8Array | null): boolean => bytes !== null && appliedHashes(p).has(sha(bytes));

  const readQuarantine = (): QuarantineRecord => {
    const b = fs.readFile(layout.quarantineRecord, MAX_FILE);
    return (b instanceof Uint8Array ? parseQuarantineRecord(Buffer.from(b).toString('utf8')) : null) ?? { version: 1, entries: [] };
  };
  const quarantine = (p: string, why: string): void => {
    fs.secureFolder(layout.quarantine, QUARANTINE_DIR_SDDL);
    const at = o.now();
    const to = W.join(layout.quarantine, `${stamp(at)}-${o.random()}-${W.basename(p)}`);
    // MoveFileExW without replace renames the file, the link itself or the folder; it never follows a link.
    try { w.moveNoReplace(p, to); } catch (e) {
      throw new WriterError('not-regular', `${p} (${why}) could not be moved to the quarantine folder (${errText(e)}); nothing was written beside it`);
    }
    const entry: QuarantineEntry = { from: p, to, at: at.toISOString(), why };
    found.quarantined.push(entry);
    const rec = readQuarantine();
    rec.entries.push(entry);
    try { fs.writeFile(layout.quarantineRecord, Buffer.from(`${JSON.stringify(rec, null, 2)}\n`, 'utf8'), PUBLIC_FILE_SDDL); } catch { /* the move is what matters; doctor also lists the folder when it can */ }
  };

  const verifyFolder = (dir: string): void => {
    const h = w.open(dir, 'query');
    if (h === null) throw new WriterError('not-regular', `${dir} could not be created`);
    try {
      const i = w.info(h);
      if (kindOf(i) !== 'dir') throw new WriterError('not-regular', `${dir} is not a folder`);
      const problem = adminOnlyProblem(parseSddl(i.sddl), dir);
      if (problem) throw new WriterError('not-regular', `${problem}; nothing was written there`);
      const got = dosPath(api.finalPath(h));
      if (!sameWindowsPath(got, dir)) throw new WriterError('not-regular', `${dir} resolves to ${got} (a link on the way); nothing was written there`);
    } finally { w.close(h); }
  };

  /** A folder that failed the check, now owned by Administrators with the protected DACL: what is in it that is not ours goes. */
  const sweep = (dir: string): void => {
    for (const name of fs.list(dir).sort()) {
      const child = W.join(dir, name);
      const i = fs.info(child);
      const k = kindOf(i);
      if (k === 'missing' || k === 'dir') continue;
      if (k === 'link') { quarantine(child, 'a link (a junction, symbolic link or mount point) in a folder a user could change'); continue; }
      if (i!.links > 1) { quarantine(child, 'a file with more than one link, in a folder a user could change'); continue; }
      let bytes: Uint8Array | null = null;
      try { bytes = w.readFile(child, MAX_FILE, false); } catch { bytes = null; }
      if (ours(child, bytes)) { fs.setFileDacl(child, RUNTIME_FILE_SDDL); continue; }
      quarantine(child, 'a file the managed install did not write, in a folder a user could change');
    }
  };

  const secureFolder = (dir: string): void => {
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const i = fs.info(dir);
      const k = kindOf(i);
      if (k === 'missing') {
        if (!w.createDirectory(dir, RUNTIME_DIR_SDDL)) continue;
        found.created.push(dir);
        verifyFolder(dir);
        return;
      }
      if (k === 'link') { fs.deleteFile(dir); continue; }
      if (k === 'file') { quarantine(dir, 'a file where a managed folder belongs'); continue; }
      const problem = adminOnlyProblem(parseSddl(i!.sddl), dir);
      if (!problem) { verifyFolder(dir); return; }
      // A folder a user could change: Administrators become its owner, it gets the protected DACL, and its strays go.
      try {
        api.takeOwnership(dir);
        const h = w.open(dir, 'write-dac');
        if (h === null) continue;
        try { if (kindOf(w.info(h)) !== 'dir') continue; w.setDacl(h, RUNTIME_DIR_SDDL); } finally { w.close(h); }
      } catch (e) {
        throw new WriterError('not-regular', `${dir} fails the administrator-only check (${problem}) and could not be re-secured (${errText(e)}); nothing was written there`);
      }
      found.resecured.push(dir);
      sweep(dir);
      verifyFolder(dir);
      return;
    }
    throw new WriterError('not-regular', `${dir} kept changing while it was secured; nothing was written there`);
  };

  const prepare = (p: string): void => {
    for (const dir of chain(p)) secureFolder(dir);
    const i = fs.info(p);
    const k = kindOf(i);
    if (k === 'link') fs.deleteFile(p);
    else if (k === 'dir') throw new WriterError('not-regular', `${p} is a folder; a managed file is written there`);
    else if (k === 'file' && i!.links > 1) quarantine(p, 'a file with more than one link');
  };

  const read = (p: string): SystemFile => {
    const absent: SystemFile = { path: p, bytes: null, text: null };
    let untrusted = false;
    for (const dir of chain(p)) {
      const k = kindOf(fs.info(dir));
      if (k !== 'dir') return absent;
      if (adminOnlyProblem(parseSddl(fs.sddl(dir) ?? ''), dir)) untrusted = true;
    }
    const i = fs.info(p);
    const k = kindOf(i);
    if (k === 'missing' || k === 'link') return absent;
    if (k === 'dir') throw new WriterError('not-regular', `${p} is a folder, not a regular file`);
    if (i!.links > 1) return absent;
    const bytes = w.readFile(p, MAX_FILE, false);
    if (bytes === null) return absent;
    // A file in a folder a user could change is the next prepare's to quarantine, unless it is what we wrote there.
    if (untrusted && !ours(p, bytes)) return absent;
    const b = Buffer.from(bytes);
    return { path: p, bytes: b, text: b.toString('utf8') };
  };

  const problemOf = (p: string, wantDir: boolean): OwnershipProblem | null => {
    const i = fs.info(p);
    const k = kindOf(i);
    if (k === 'missing') return null;
    if (k === 'link') return { path: p, problem: 'a link (a junction, symbolic link or mount point)', fix: REINSTALL };
    if ((k === 'dir') !== wantDir) return { path: p, problem: wantDir ? 'a file where a folder belongs' : 'a folder, not a regular file', fix: REINSTALL };
    if (!wantDir && i!.links > 1) return { path: p, problem: 'a file with more than one link', fix: REINSTALL };
    const problem = adminOnlyProblem(parseSddl(i!.sddl), p);
    return problem ? { path: p, problem: problem.startsWith(`${p} `) ? problem.slice(p.length + 1) : problem, fix: REINSTALL } : null;
  };

  const ownerChain = (p: string): { missing: boolean; problems: OwnershipProblem[] } => {
    const problems: OwnershipProblem[] = [];
    let dirs: string[];
    try { dirs = chain(p); } catch (e) { return { missing: false, problems: [{ path: p, problem: errText(e), fix: REINSTALL }] }; }
    for (const d of dirs) { const x = problemOf(d, true); if (x) problems.push(x); }
    const missing = kindOf(fs.info(p)) === 'missing';
    if (!missing) { const x = problemOf(p, false); if (x) problems.unshift(x); }
    return { missing, problems };
  };

  const binaryChecks = (binary: string): VerifyCheck[] => {
    const i = fs.info(binary);
    if (kindOf(i) === 'missing') return [{ id: 'binary', ok: false, detail: `${binary} is missing: every call is blocked where the entries fail closed, and not checked where they do not`, path: binary }];
    const x = problemOf(binary, false);
    const dir = W.dirname(binary);
    const d = adminOnlyProblem(parseSddl(fs.sddl(dir) ?? ''), dir, { requireProtected: true });
    const ok = x === null && d === null && kindOf(fs.info(dir)) === 'dir';
    return [{ id: 'binary', ok, detail: ok ? `${binary} is installed, and it and ${dir} pass the administrator-only check` : x ? `${binary} is ${x.problem}, so a user could replace the binary the entries run (${x.fix})` : `${d ?? `${dir} is not a folder`}: a user could replace the binary the entries run (${REINSTALL})`, path: binary }];
  };

  const backupsFs = (): WriterFs => ({
    os: 'win32',
    path: W,
    lstat: (p) => { const k = kindOf(fs.info(p)); return k === 'missing' ? null : { kind: k === 'dir' ? 'dir' : k === 'link' ? 'link' : 'file', mode: null, uid: null }; },
    stat: (p) => { const k = kindOf(fs.info(p)); return k === 'missing' ? null : { kind: k === 'dir' ? 'dir' : k === 'link' ? 'link' : 'file', mode: null, uid: null }; },
    realpath: (p) => p,
    readFile(p) {
      const b = fs.readFile(p, MAX_FILE, { secret: true });
      if (b === null) return null;
      if (!(b instanceof Uint8Array)) throw new WriterError('not-regular', `${p} is not a backup the managed install can trust (${b.untrusted})`);
      return Buffer.from(b);
    },
    exists: (p) => kindOf(fs.info(p)) !== 'missing',
    isExecutable: () => false,
    findExecutable: () => null,
    atomicWrite(file, data) { fs.writeFile(file, typeof data === 'string' ? Buffer.from(data, 'utf8') : data, SECRET_FILE_SDDL); },
    writeNewPrivate(file, bytes) {
      if (kindOf(fs.info(file)) !== 'missing') return false;
      fs.createNew(file, bytes, SECRET_FILE_SDDL);
      return true;
    },
    ensurePrivateDir(dir) {
      fs.secureFolder(layout.backupsDir, PRIVATE_DIR_SDDL);
      if (!sameWindowsPath(dir, layout.backupsDir)) fs.secureFolder(dir, PRIVATE_DIR_SDDL);
    },
    unlink: (p) => { fs.deleteFile(p); },
    lock: () => { throw new Error('the backups take no lock of their own'); },
    key: (p) => windowsPathKey(p) ?? p,
    same: (a, b) => sameWindowsPath(a, b),
    isUnder: (child, parent) => isUnderWindowsPath(child, parent),
  });

  const store = (runtime: string): ManagedStoreHandle => {
    if (!/^[a-z][a-z0-9-]{0,63}$/.test(runtime)) throw new WriterError('unsupported', `${runtime} is not a runtime name`);
    const s = new BackupStore(W.join(layout.backupsDir, runtime), backupsFs());
    return {
      store: s,
      load: () => s.load() as unknown as ManagedIndex,
      save: (i) => s.save(i as unknown as Parameters<BackupStore['save']>[0]),
    };
  };

  return {
    os: 'win32',
    read,
    write(p, data) {
      prepare(p);
      fs.writeFile(p, typeof data === 'string' ? Buffer.from(data, 'utf8') : data, RUNTIME_FILE_SDDL);
    },
    prepare,
    unlink(p) { fs.deleteFile(p); },
    async lock(name, fn) {
      if (!/^[a-z][a-z0-9-]{0,63}$/.test(name)) throw new WriterError('unsupported', `${name} is not a lock name`);
      fs.secureFolder(layout.locksDir, PRIVATE_DIR_SDDL);
      try {
        return await fs.withLock(W.join(layout.locksDir, `${name}.lock`), async () => fn(), LOCK_WAIT_MS);
      } catch (e) {
        if (e instanceof Error && /another managed install holds/.test(e.message)) throw new WriterError('locked', e.message);
        throw e;
      }
    },
    store,
    ownerChain,
    binaryChecks,
    found,
  };
}
