/**
 * A fake Windows machine for the suites (writers, doctor, scan, init on Windows), built on the `FakeWin32`
 * (`./fake-win32.ts`: an in-memory NTFS-like tree keyed case-insensitively, with security descriptors, handles and
 * `LockFileEx` locks). It gives:
 *
 *   - `platform`: the real `windowsPlatform` (`../../src/platform/windows.ts`) over the fake, so the writers' locks
 *     and atomic replaces are the own code;
 *   - `io`: `WindowsReadIo` over the same tree (the writers' reads);
 *   - `doctorFs` and `scanFs`: doctor's and the scan's reads over the same tree;
 *   - a profile with a space in it (`C:\Users\Jane Doe`), and helpers to lay files out with the DACL a file under the
 *     profile inherits.
 */
import { createHash } from 'node:crypto';
import type { DoctorFs } from '../../src/doctor/context';
import type { FileFacts } from '../../src/hook/config';
import { windowsPlatform, type WindowsPlatform } from '../../src/platform/windows';
import { SCAN_LIMIT } from '@governagents/policy/classify';
import type { ReadFile, ScanFs } from '../../src/scan/files';
import type { WindowsReadIo } from '../../src/writers/fs';
import { FakeWin32, PROFILE_SDDL, USER_SID } from './fake-win32';

export const PROFILE = 'C:\\Users\\Jane Doe';
/** The DACL a folder under the profile inherits (SYSTEM, Administrators and the user, inherited). */
export const INHERITED_DIR_SDDL = `O:${USER_SID}D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;${USER_SID})`;
/** The DACL a file under the profile inherits. */
export const INHERITED_FILE_SDDL = `O:${USER_SID}D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;${USER_SID})`;

const enoent = (p: string) => Object.assign(new Error(`ENOENT: no such file or directory, '${p}'`), { code: 'ENOENT' });

export class FakeWindowsHost {
  readonly win32: FakeWin32;
  readonly platform: WindowsPlatform;
  readonly io: WindowsReadIo;
  readonly doctorFs: DoctorFs;
  readonly scanFs: ScanFs;

  constructor(opts: { profile?: string; share?: FakeWindowsHost } = {}) {
    this.win32 = new FakeWin32(opts.share?.win32);
    if (!opts.share) {
      const profile = opts.profile ?? PROFILE;
      this.win32.name = 'Jane Doe';
      this.win32.folders = { Profile: profile, ProgramData: 'C:\\ProgramData', RoamingAppData: `${profile}\\AppData\\Roaming`, LocalAppData: `${profile}\\AppData\\Local`, System: 'C:\\WINDOWS\\system32', ProgramFiles: 'C:\\Program Files' };
      this.win32.mkdir(profile, PROFILE_SDDL);
      for (const d of ['AppData', 'AppData\\Local', 'AppData\\Roaming']) this.win32.mkdir(`${profile}\\${d}`, INHERITED_DIR_SDDL);
      this.win32.mkdir('C:\\WINDOWS', 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
      this.win32.mkdir('C:\\WINDOWS\\system32', 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
    }
    this.platform = windowsPlatform({ win32: this.win32, now: () => this.win32.now, pid: 4242 });
    const w = this.win32;
    const kind = (p: string): 'file' | 'dir' | 'link' | null => {
      const n = w.node(p);
      if (!n) return null;
      return n.reparse ? 'link' : n.kind;
    };
    this.io = {
      lstat: (p) => { const k = kind(p); return k ? { kind: k, size: w.node(p)!.bytes.length } : null; },
      // The fake records no link targets: a link resolves to itself.
      stat: (p) => { const n = w.node(p); return n ? { kind: n.kind, size: n.bytes.length } : null; },
      realpath: (p) => { if (!w.exists(p)) throw enoent(p); return p; },
      readFile: (p) => { const n = w.node(p); if (!n) return null; if (n.kind !== 'file') throw Object.assign(new Error('EISDIR'), { code: 'EISDIR' }); return Buffer.from(n.bytes); },
      unlink: (p) => w.deleteFile(p),
      readdir: (p) => w.list(p),
    };
    const facts = (p: string): FileFacts => {
      const n = w.node(p);
      if (!n) throw enoent(p);
      return { isFile: n.kind === 'file' && !n.reparse, isDirectory: n.kind === 'dir' && !n.reparse, isSymlink: n.reparse, uid: -1, mode: 0, size: n.bytes.length };
    };
    this.doctorFs = {
      lstat: facts,
      stat: (p) => { const f = facts(p); return { ...f, isSymlink: false, isFile: w.node(p)!.kind === 'file', isDirectory: w.node(p)!.kind === 'dir' }; },
      readFile: (p) => { const n = w.node(p); if (!n) throw enoent(p); if (n.kind !== 'file') throw Object.assign(new Error('EISDIR'), { code: 'EISDIR' }); return Buffer.from(n.bytes).toString('utf8'); },
      readdir: (p) => { if (!w.exists(p)) throw enoent(p); return w.list(p); },
      realpath: (p) => { if (!w.exists(p)) throw enoent(p); return p; },
      mtimeMs: () => w.now,
      hashFile: async (p) => { const n = w.node(p); if (!n) throw enoent(p); return { path: p, sha256: createHash('sha256').update(n.bytes).digest('hex'), size: n.bytes.length }; },
    };
    this.scanFs = {
      readCapped: (file, limit = SCAN_LIMIT): ReadFile => {
        const n = w.node(file);
        if (!n) return { state: 'absent', path: file };
        if (n.kind !== 'file') return { state: 'error', path: file, reason: 'not a regular file' };
        const truncated = n.bytes.length > limit;
        return { state: 'ok', path: file, text: Buffer.from(n.bytes.subarray(0, Math.min(n.bytes.length, limit))).toString('utf8').replace(/^\uFEFF/, ''), truncated, mode: 0, uid: -1, symlink: n.reparse };
      },
      readdir: (p) => w.list(p),
      lstat: (p) => { const n = w.node(p); if (!n) throw enoent(p); return { isFile: n.kind === 'file' && !n.reparse, isDirectory: n.kind === 'dir' && !n.reparse, isSymlink: n.reparse }; },
      modes: false,
    };
  }

  get profile(): string { return this.win32.folders.Profile; }

  /** A folder and every missing folder above it, with the inherited DACL. */
  dir(p: string, sddl: string = INHERITED_DIR_SDDL): this {
    const parts = p.split('\\');
    for (let i = 2; i <= parts.length; i += 1) {
      const at = parts.slice(0, i).join('\\');
      if (!this.win32.exists(at)) this.win32.mkdir(at, sddl);
    }
    return this;
  }

  /** A file (its folders created), with the DACL a file under the profile inherits unless given. */
  file(p: string, content: string | Uint8Array, sddl: string = INHERITED_FILE_SDDL): this {
    this.dir(p.slice(0, p.lastIndexOf('\\')));
    this.win32.writeFile(p, content, sddl);
    return this;
  }

  /** The file's bytes, or null. */
  bytes(p: string): Buffer | null { const n = this.win32.node(p); return n ? Buffer.from(n.bytes) : null; }
  text(p: string): string | null { return this.win32.text(p); }
  exists(p: string): boolean { return this.win32.exists(p); }
}
