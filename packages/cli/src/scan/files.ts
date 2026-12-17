/**
 * Reading a file for `governagents scan`: at most 1 MiB of a regular file
 * (the detector's own scan limit, `SCAN_LIMIT`), its mode and owner, whether it is a symbolic link,
 * and why it could not be read. Read only; nothing here writes.
 *
 * Every read the scan makes goes through `ScanFs` (`realScanFs` by default), so the Windows scan runs on
 * macOS and Linux against a fake Windows file system; a UTF-8 byte-order mark is read past; on Windows the POSIX
 * mode bits mean nothing, so a report there shows no mode (`modes: false`); and a path under a Windows profile is
 * shown as `~\…`, matched case-insensitively with the drive letter normalised (`windowsHomeRelative`).
 */
import { closeSync, fstatSync, lstatSync, openSync, readdirSync, readSync, statSync } from 'node:fs';
import * as path from 'node:path';
import { SCAN_LIMIT } from '@governagents/policy/classify';
import { isUnderWindowsPath, isWindowsPath, windowsHomeRelative, windowsPathKey } from '../platform/windows-paths';

export type ReadFile =
  | { state: 'absent'; path: string }
  | { state: 'error'; path: string; reason: string }
  | { state: 'ok'; path: string; text: string; truncated: boolean; mode: number; uid: number; symlink: boolean };

const errCode = (e: unknown) => (typeof e === 'object' && e !== null && 'code' in e ? String((e as { code: unknown }).code) : '');

/** A regular file's text, up to `limit` bytes. A missing file is `absent`; anything else that stops the read is `error` with the errno code only. */
export function readCapped(file: string, limit: number = SCAN_LIMIT): ReadFile {
  let symlink = false;
  try {
    symlink = lstatSync(file).isSymbolicLink();
    // stat before open: a FIFO or a device would block or never end.
    if (!statSync(file).isFile()) return { state: 'error', path: file, reason: 'not a regular file' };
  } catch (e) {
    const code = errCode(e);
    if (code === 'ENOENT' || code === 'ENOTDIR') return { state: 'absent', path: file };
    return { state: 'error', path: file, reason: `cannot read it (${code || 'error'})` };
  }
  let fd: number;
  try { fd = openSync(file, 'r'); } catch (e) { return { state: 'error', path: file, reason: `cannot read it (${errCode(e) || 'error'})` }; }
  try {
    const st = fstatSync(fd);
    const want = Math.min(st.size, limit + 1);
    const buf = Buffer.alloc(want);
    let got = 0;
    while (got < want) {
      const n = readSync(fd, buf, got, want - got, got);
      if (n === 0) break;
      got += n;
    }
    const truncated = got > limit;
    const text = buf.subarray(0, Math.min(got, limit)).toString('utf8').replace(/^\uFEFF/, '');
    buf.fill(0);
    return { state: 'ok', path: file, text, truncated, mode: st.mode & 0o7777, uid: st.uid, symlink };
  } catch (e) {
    return { state: 'error', path: file, reason: `cannot read it (${errCode(e) || 'error'})` };
  } finally {
    closeSync(fd);
  }
}

/** What a path is, for the `.env` walk. */
export interface ScanStat { isFile: boolean; isDirectory: boolean; isSymlink: boolean }

/** The scan's reads (`realScanFs`, or a fake Windows file system in the tests). */
export interface ScanFs {
  readCapped(file: string, limit?: number): ReadFile;
  readdir(dir: string): string[];
  /** The path itself (a symbolic link or junction is `isSymlink`); throws when it does not exist. */
  lstat(p: string): ScanStat;
  /** Whether POSIX mode bits mean anything here (false on Windows: the DACL decides who reads a file). */
  readonly modes: boolean;
}

export const realScanFs: ScanFs = {
  readCapped: (file, limit) => readCapped(file, limit),
  readdir: (dir) => readdirSync(dir),
  lstat: (p) => { const st = lstatSync(p); return { isFile: st.isFile(), isDirectory: st.isDirectory(), isSymlink: st.isSymbolicLink() }; },
  modes: process.platform !== 'win32',
};

/** `0644`. */
export const octalMode = (mode: number) => `0${(mode & 0o777).toString(8).padStart(3, '0')}`;

/** Readable by the group or by others. */
export const readableByOthers = (mode: number) => (mode & 0o044) !== 0;

/** `./…` for a path in the repository, `~/…` under the home directory, for the text report (the JSON keeps absolute paths). */
export function displayPath(p: string, home: string, project?: string | null): string {
  if (isWindowsPath(home)) {
    // `.\…` in the repository, `~\…` under the profile, as Windows compares paths (any case, either separator).
    if (project && isWindowsPath(project) && isUnderWindowsPath(p, project) && windowsPathKey(p) !== windowsPathKey(project)) {
      const segs = (x: string) => x.split(/[\\/]+/).filter((seg) => seg !== '' && seg !== '.');
      return `.\\${segs(p).slice(segs(project).length).join('\\')}`;
    }
    const rel = windowsHomeRelative(p, home);
    return rel === p ? p : rel.replace(/\//g, '\\');
  }
  const r = project?.replace(/\/+$/, '');
  if (r && p.startsWith(`${r}/`)) return `./${p.slice(r.length + 1)}`;
  const h = home.replace(/\/+$/, '');
  if (p === h) return '~';
  return p.startsWith(`${h}/`) ? `~/${p.slice(h.length + 1)}` : p;
}

/** A path from an environment variable: absolute, or `~/`-relative; null otherwise (a relative one would depend on the working directory). */
export function envPath(value: string | undefined, home: string): string | null {
  if (!value) return null;
  if (isWindowsPath(home)) {
    // A Windows home takes `~\` too, and only a drive or UNC path is absolute there.
    if (value.startsWith('~/') || value.startsWith('~\\')) return path.win32.join(home, value.slice(2));
    return isWindowsPath(value) ? value : null;
  }
  if (value.startsWith('~/')) return path.join(home, value.slice(2));
  return path.isAbsolute(value) ? value : null;
}
