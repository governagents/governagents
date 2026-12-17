/**
 * The managed installer's file calls on Windows, which run elevated ("Rules
 * every W step follows": "Machine-wide folders are checked, never trusted as found" and "Elevated code never follows a
 * reparse point under `ProgramData`").
 *
 * A standard user can create folders under `ProgramData`, and a junction there without any privilege. So every path
 * the installer creates, deletes or re-permissions is opened with `FILE_FLAG_OPEN_REPARSE_POINT |
 * FILE_FLAG_BACKUP_SEMANTICS` (the `Win32.open`, every mode), and:
 *
 *   - a link (junction, symbolic link or mount point) on the path is removed itself, never followed and never its
 *     target (`RemoveDirectoryW` for a folder link, `DeleteFileW` for a file link), and reported;
 *   - a real folder that fails the administrator-only check is renamed aside (`MoveFileExW` without replace renames the
 *     folder itself), to `<name>.untrusted-<random>`, and reported; its contents are never deleted;
 *   - a folder is created fresh with `CreateDirectoryW` and `SECURITY_ATTRIBUTES` carrying its protected DACL, and one
 *     that passed the check gets that DACL set again (an earlier install's, or an administrator's);
 *   - a file is written to a temporary file created with `CREATE_NEW` and its own DACL, whose handle's final path
 *     (`GetFinalPathNameByHandleW`) must be where it was asked for, then moved over the target (`MoveFileExW` with
 *     replace: a link at the target is replaced itself, and removed first anyway);
 *   - a file that is in use when it is deleted is scheduled for deletion at the next restart
 *     (`MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)`).
 *
 * The folder above each managed folder (`ProgramFiles`, `ProgramData`) is a known folder and is trusted as it is.
 *
 * Pure: the `Win32` and the few calls it lacks (`ElevatedApi`) are injected; `./windows-managed-ffi.ts` implements
 * them with `bun:ffi` on a Windows host, the tests with a fake. Open source (`packages/cli`).
 */
import * as nodePath from 'node:path';
import { adminOnlyProblem, parseSddl, SID } from '../platform/windows-acl';
import { FILE_ATTRIBUTE, Win32Error, WIN32_ERROR, type Win32, type Win32FileInfo, type Win32Handle } from '../platform/windows';
import { sameWindowsPath } from '../platform/windows-paths';

const W = nodePath.win32;

/** The calls the `Win32` does not make. */
export interface ElevatedApi {
  /** `RemoveDirectoryW`: an empty folder, or a folder link itself (never its target). */
  removeDirectory(path: string): void;
  /** `GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED | VOLUME_NAME_DOS)` of an open handle (`\\?\` first). */
  finalPath(handle: Win32Handle): string;
  /** `MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)`: deleted at the next restart (a folder only when empty then). */
  deleteAtReboot(path: string): void;
  /** The names in a folder; null when it cannot be listed. */
  list(dir: string): string[] | null;
  /**
   * Make `BUILTIN\Administrators` the owner of `path` itself (never a link's target): `CreateFileW` with
   * `WRITE_OWNER | READ_CONTROL` and `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`, after enabling
   * `SeTakeOwnershipPrivilege` and `SeRestorePrivilege`, then `SetSecurityInfo(OWNER_SECURITY_INFORMATION)`. Taking
   * ownership first gives the right to reset a DACL that grants the installer nothing.
   */
  takeOwnership(path: string): void;
}

/** What the installer found and did about it, for its output (and `doctor`). */
export interface ElevatedReport {
  removedLinks: string[];
  renamedAside: Array<{ from: string; to: string }>;
  resecured: string[];
  scheduled: string[];
}

export const emptyReport = (): ElevatedReport => ({ removedLinks: [], renamedAside: [], resecured: [], scheduled: [] });

type Kind = 'missing' | 'link' | 'dir' | 'file';
const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));
const codeOf = (e: unknown): number | null => (e instanceof Win32Error ? e.code : e && typeof e === 'object' && 'code' in e && typeof (e as { code: unknown }).code === 'number' ? (e as { code: number }).code : null);
const IN_USE: ReadonlySet<number> = new Set([WIN32_ERROR.SHARING_VIOLATION, WIN32_ERROR.ACCESS_DENIED, WIN32_ERROR.LOCK_VIOLATION]);
const GONE: ReadonlySet<number> = new Set([WIN32_ERROR.FILE_NOT_FOUND, WIN32_ERROR.PATH_NOT_FOUND]);
const ADMINS: ReadonlySet<string> = new Set([SID.SYSTEM, SID.ADMINISTRATORS, SID.TRUSTED_INSTALLER]);

/** Whether two descriptors carry the same DACL (protected, and the same ACEs in any order), however the SDDL spells them. */
export function sameDacl(a: string, b: string): boolean {
  const x = parseSddl(a)?.dacl;
  const y = parseSddl(b)?.dacl;
  if (!x || !y || x.protected !== y.protected || x.aces.length !== y.aces.length) return false;
  const key = (e: { type: string; flags: string[]; mask: number; sid: string }) => `${e.type};${[...e.flags].sort().join('')};${e.mask >>> 0};${e.sid.toUpperCase()}`;
  const ka = x.aces.map(key).sort();
  const kb = y.aces.map(key).sort();
  return ka.every((k, i) => k === kb[i]);
}

/** `\\?\C:\x` and `\\?\UNC\server\share\x` as `C:\x` and `\\server\share\x`. */
export function dosPath(finalPath: string): string {
  if (/^\\\\\?\\UNC\\/i.test(finalPath)) return `\\\\${finalPath.slice(8)}`;
  if (finalPath.startsWith('\\\\?\\')) return finalPath.slice(4);
  return finalPath;
}

export interface ElevatedFs {
  readonly report: ElevatedReport;
  /** What `p` is, without following a link. */
  kind(p: string): Kind;
  /**
   * `dir` as an administrator-only folder with `sddl`: a link there removed, a real folder that fails the check (or a
   * file) renamed aside, a missing one created with `sddl`, one that passes given `sddl` again. Throws when it cannot.
   */
  secureFolder(dir: string, sddl: string): void;
  /** Write `bytes` to `file` (in a folder `secureFolder` made) with `sddl`, atomically, never through a link. */
  writeFile(file: string, bytes: Uint8Array, sddl: string): void;
  /** Create `file` with `CREATE_NEW` and `sddl` (never over an existing file, never through a link) and write `bytes`. */
  createNew(file: string, bytes: Uint8Array, sddl: string): void;
  /**
   * A file's bytes when it is a regular file whose write rights are administrators' only (with `secret`, no other
   * principal holds any right): null when it is missing; `{ untrusted }` when it is a link or fails the check.
   */
  readFile(file: string, maxBytes: number, opts?: { secret?: boolean }): Uint8Array | null | { untrusted: string };
  /** Set the DACL of an existing regular file (never a link). */
  setFileDacl(file: string, sddl: string): void;
  /** Move a file within the managed folders (`MoveFileExW` with replace). */
  moveReplace(from: string, to: string): void;
  /** Delete a file (a link itself); one in use is scheduled for the next restart. `false` when it was not there. */
  deleteFile(file: string): boolean;
  /** Remove an empty folder (a folder link itself); one that is not empty or in use is scheduled for the next restart. */
  removeFolder(dir: string): boolean;
  list(dir: string): string[];
  /** Run `fn` holding `LockFileEx` on `lock` (created with the secret DACL). */
  withLock<T>(lock: string, fn: () => Promise<T>, waitMs: number): Promise<T>;
  /** A file's SDDL, read without following a link; null when missing. */
  sddl(p: string): string | null;
  /** The info of a path without following a link; null when missing. */
  info(p: string): Win32FileInfo | null;
}

export function elevatedFs(w: Win32, api: ElevatedApi, random: () => string): ElevatedFs {
  const report = emptyReport();
  const inspect = (p: string): Win32FileInfo | null => {
    const h = w.open(p, 'query');
    if (h === null) return null;
    try { return w.info(h); } finally { w.close(h); }
  };
  const kindOf = (i: Win32FileInfo | null): Kind => (i === null ? 'missing' : (i.attributes & FILE_ATTRIBUTE.REPARSE_POINT) !== 0 ? 'link' : (i.attributes & FILE_ATTRIBUTE.DIRECTORY) !== 0 ? 'dir' : 'file');
  const removeLink = (p: string, info: Win32FileInfo): void => {
    if ((info.attributes & FILE_ATTRIBUTE.DIRECTORY) !== 0) api.removeDirectory(p);
    else w.deleteFile(p);
    report.removedLinks.push(p);
  };
  const checkFinal = (h: Win32Handle, want: string): void => {
    const got = dosPath(api.finalPath(h));
    if (!sameWindowsPath(got, want)) throw new Error(`${want} resolves to ${got} (a link on the way); nothing was written there`);
  };
  /** The folder is admin-only, a real folder, and resolves to itself. */
  const verifyFolder = (dir: string): void => {
    const h = w.open(dir, 'query');
    if (h === null) throw new Error(`${dir} could not be created`);
    try {
      const i = w.info(h);
      if (kindOf(i) !== 'dir') throw new Error(`${dir} is not a folder`);
      const problem = adminOnlyProblem(parseSddl(i.sddl), dir, { requireProtected: true });
      if (problem) throw new Error(problem);
      checkFinal(h, dir);
    } finally { w.close(h); }
  };
  const aside = (p: string): string => {
    for (let i = 0; i < 8; i += 1) {
      const to = `${p}.untrusted-${random()}`;
      try { w.moveNoReplace(p, to); report.renamedAside.push({ from: p, to }); return to; } catch (e) {
        if (codeOf(e) === WIN32_ERROR.ALREADY_EXISTS || codeOf(e) === WIN32_ERROR.FILE_EXISTS) continue;
        throw new Error(`${p} could not be renamed aside (${errText(e)}); nothing was installed there`);
      }
    }
    throw new Error(`every ${W.basename(p)}.untrusted-* name tried is taken`);
  };

  const fs: ElevatedFs = {
    report,
    kind: (p) => kindOf(inspect(p)),
    secureFolder(dir, sddl) {
      for (let attempt = 0; attempt < 3; attempt += 1) {
        const i = inspect(dir);
        const k = kindOf(i);
        if (k === 'link') { removeLink(dir, i!); continue; }
        if (k === 'file') { aside(dir); continue; }
        if (k === 'dir') {
          const problem = adminOnlyProblem(parseSddl(i!.sddl), dir, { requireProtected: true });
          if (problem) { aside(dir); continue; }
          // An administrator's folder (an earlier install's): its DACL is set to exactly ours.
          if (!sameDacl(i!.sddl, sddl)) {
            const h = w.open(dir, 'write-dac');
            if (h === null) continue;
            try { if (kindOf(w.info(h)) !== 'dir') throw new Error(`${dir} changed while it was checked`); w.setDacl(h, sddl); } finally { w.close(h); }
            report.resecured.push(dir);
          }
          verifyFolder(dir);
          return;
        }
        if (!w.createDirectory(dir, sddl)) continue;
        verifyFolder(dir);
        return;
      }
      throw new Error(`${dir} kept changing while it was secured; nothing was installed there`);
    },
    createNew(file, bytes, sddl) {
      const dir = W.dirname(file);
      const dh = w.open(dir, 'query');
      if (dh === null) throw new Error(`${dir} does not exist`);
      try { if (kindOf(w.info(dh)) !== 'dir') throw new Error(`${dir} is not a folder`); checkFinal(dh, dir); } finally { w.close(dh); }
      const h = w.open(file, 'create-new', sddl);
      if (h === null) throw new Error(`${file} could not be created`);
      let written = false;
      try {
        checkFinal(h, file);
        w.write(h, bytes);
        w.flush(h);
        written = true;
      } finally {
        try { w.close(h); } catch { /* a broken handle */ }
        if (!written) { try { w.deleteFile(file); } catch { /* nothing to remove */ } }
      }
    },
    writeFile(file, bytes, sddl) {
      const dir = W.dirname(file);
      const cur = inspect(file);
      if (kindOf(cur) === 'link') removeLink(file, cur!);
      else if (kindOf(cur) === 'dir') throw new Error(`${file} is a folder`);
      const tmp = W.join(dir, `.${W.basename(file)}.${random()}.tmp`);
      fs.createNew(tmp, bytes, sddl);
      let placed = false;
      try {
        for (let i = 0; ; i += 1) {
          try { w.moveReplace(tmp, file); break; } catch (e) { const c = codeOf(e); if (i >= 40 || c === null || !IN_USE.has(c)) throw e; w.sleep(50); }
        }
        placed = true;
      } finally {
        if (!placed) { try { w.deleteFile(tmp); } catch { /* nothing to remove */ } }
      }
    },
    readFile(file, maxBytes, opts = {}) {
      const i = inspect(file);
      const k = kindOf(i);
      if (k === 'missing') return null;
      if (k !== 'file') return { untrusted: `${file} is ${k === 'link' ? 'a link' : 'a folder'}` };
      const sd = parseSddl(i!.sddl);
      const problem = adminOnlyProblem(sd, file);
      if (problem) return { untrusted: problem };
      if (opts.secret && sd?.dacl?.aces.some((a) => a.type !== 'D' && a.mask !== 0 && !ADMINS.has(a.sid))) return { untrusted: `${file} can be read by an account that is not an administrator` };
      const bytes = w.readFile(file, maxBytes, false);
      return bytes;
    },
    setFileDacl(file, sddl) {
      const h = w.open(file, 'write-dac');
      if (h === null) throw new Error(`${file} does not exist`);
      try { if (kindOf(w.info(h)) !== 'file') throw new Error(`${file} is not a regular file`); w.setDacl(h, sddl); } finally { w.close(h); }
    },
    moveReplace(from, to) {
      const cur = inspect(to);
      if (kindOf(cur) === 'link') removeLink(to, cur!);
      w.moveReplace(from, to);
    },
    deleteFile(file) {
      const i = inspect(file);
      const k = kindOf(i);
      if (k === 'missing') return false;
      if (k === 'link') { removeLink(file, i!); return true; }
      if (k === 'dir') throw new Error(`${file} is a folder`);
      try { w.deleteFile(file); return true; } catch (e) {
        const c = codeOf(e);
        if (c !== null && GONE.has(c)) return false;
        if (c !== null && IN_USE.has(c)) { api.deleteAtReboot(file); report.scheduled.push(file); return true; }
        throw e;
      }
    },
    removeFolder(dir) {
      const i = inspect(dir);
      const k = kindOf(i);
      if (k === 'missing') return false;
      if (k === 'link') { removeLink(dir, i!); return true; }
      if (k === 'file') throw new Error(`${dir} is a file`);
      try { api.removeDirectory(dir); return true; } catch {
        // Not empty yet (a file scheduled for the restart, or one we keep) or in use: removed at the restart if empty then.
        api.deleteAtReboot(dir);
        report.scheduled.push(dir);
        return true;
      }
    },
    list(dir) {
      return api.list(dir) ?? [];
    },
    async withLock(lock, fn, waitMs) {
      const SECRET = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)';
      const cur = inspect(lock);
      if (kindOf(cur) === 'link') removeLink(lock, cur!);
      const h = w.open(lock, 'lock', SECRET);
      if (h === null) throw new Error(`${lock} could not be opened`);
      try {
        if (kindOf(w.info(h)) !== 'file') throw new Error(`${lock} is not a regular file`);
        let waited = 0;
        while (!w.tryLock(h)) {
          if (waited >= waitMs) throw new Error(`another managed install holds ${lock}; try again when it has finished`);
          w.sleep(50);
          waited += 50;
        }
        try { return await fn(); } finally { try { w.unlock(h); } catch { /* closing releases it */ } }
      } finally {
        w.close(h);
      }
    },
    sddl: (p) => inspect(p)?.sddl ?? null,
    info: (p) => inspect(p),
  };
  return fs;
}
