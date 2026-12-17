/**
 * A fake `Win32`: an in-memory NTFS-like tree with
 * security descriptors as SDDL, handles, `LockFileEx` locks and a call log,
 * so `../../src/platform/windows.ts` and the stores over it run on Linux and
 * macOS. Paths are keyed case-insensitively (`windowsPathKey`), as NTFS
 * compares them. Several fakes may share one tree (`share`), each standing for
 * a process: a lock held through one is refused through another, and
 * `die()` drops a process's handles the way the OS does after
 * `TerminateProcess`.
 *
 * A link may name a `target` (a junction to a decoy folder). As on Windows, a link in the middle of a
 * path is followed, and the last component is opened itself (every mode opens with `FILE_FLAG_OPEN_REPARSE_POINT`;
 * `readFile` follows it, as a plain open does). An SDDL that starts with `O:` keeps its owner (an elevated process
 * may name Administrators as the owner of what it creates); `removeDirectory`, `finalPathOf` and `deleteAtReboot`
 * are the extra calls the managed installer makes.
 */
import { windowsPathKey } from '../../src/platform/windows-paths';
import { FILE_ATTRIBUTE, Win32Error, WIN32_ERROR, type KnownFolder, type Win32, type Win32FileInfo, type Win32Handle, type Win32OpenMode } from '../../src/platform/windows';

export const USER_SID = 'S-1-5-21-1111111111-2222222222-3333333333-1001';
export const OTHER_SID = 'S-1-5-21-1111111111-2222222222-3333333333-1002';
/** A custom domain group. */
export const GROUP_SID = 'S-1-5-21-1111111111-2222222222-3333333333-2001';

/** The DACL a fresh profile folder has: SYSTEM, Administrators and the user, inherited by its children. */
export const PROFILE_SDDL = `O:${USER_SID}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;${USER_SID})`;
/** `C:\ProgramData` as Windows ships it: users may create folders and files there, and children inherit write-data. */
export const PROGRAM_DATA_SDDL = 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;DCLCRPCR;;;BU)(A;OICIIO;GA;;;CO)';
/** An administrator-only folder (what lays down) and a file inside it. */
export const ADMIN_DIR_SDDL = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)';
export const ADMIN_FILE_SDDL = 'O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)';

interface Node {
  kind: 'file' | 'dir';
  bytes: Uint8Array;
  sddl: string;
  reparse: boolean;
  links: number;
  index: bigint;
  /** Where a link points (a key); followed when the link is a middle component. */
  target?: string;
}

interface Tree {
  nodes: Map<string, Node>;
  /** lock key -> the owning fake and its handle */
  locks: Map<string, { owner: FakeWin32; handle: Win32Handle }>;
  /** Open `read-hold` handles (read sharing only) and handles open for writing, by key, across processes. */
  holds?: Map<string, number>;
  writers?: Map<string, number>;
  /** Files a process runs from (a mapped image): renamed freely, never deleted or replaced while running. */
  images?: Set<Node>;
  /** `MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)` registrations, in order. */
  pendingDeletes?: string[];
  nextIndex: bigint;
  clock: { ms: number };
}

export interface FakeCall {
  op: string;
  path?: string;
  mode?: Win32OpenMode;
  sddl?: string;
  bytes?: number;
}

const keyOf = (p: string): string => {
  const k = windowsPathKey(p);
  if (k === null) throw new Error(`fake-win32: not a Windows path: ${p}`);
  return k;
};
const parentKey = (k: string): string | null => {
  const i = k.lastIndexOf('\\');
  if (i < 0) return null;
  const up = k.slice(0, i);
  return /^[a-z]:$/.test(up) ? `${up}\\` : up;
};

/** The SDDL with its DACL part replaced (the owner kept: `SetSecurityInfo` with `DACL_SECURITY_INFORMATION` sets the DACL only). */
function withDacl(sddl: string, dacl: string): string {
  const owner = /^O:([^:]*?)(?=[GDS]:|$)/.exec(sddl)?.[1];
  const at = dacl.indexOf('D:');
  return `${owner ? `O:${owner}` : ''}${at > 0 && /^[OG]:/.test(dacl) ? dacl.slice(at) : dacl}`;
}

export class FakeWin32 implements Win32 {
  readonly tree: Tree;
  readonly calls: FakeCall[] = [];
  sid = USER_SID;
  name = 'ada';
  folders: Record<KnownFolder, string> = { Profile: 'C:\\Users\\Ada', ProgramData: 'C:\\ProgramData', RoamingAppData: 'C:\\Users\\Ada\\AppData\\Roaming', LocalAppData: 'C:\\Users\\Ada\\AppData\\Local', System: 'C:\\WINDOWS\\system32', ProgramFiles: 'C:\\Program Files' };
  /** The next `moveReplace` calls that fail with a sharing violation. */
  sharingViolations = 0;
  /** Every `moveReplace` fails with this code (a permanent failure). */
  moveError: number | null = null;
  /** `write` fails (after the file was created). */
  failWrites = false;
  /** Called on every `sleep` (tests use it to act while a lock is waited on). */
  onSleep: ((ms: number) => void) | null = null;
  private readonly handles = new Map<Win32Handle, { key: string; mode: Win32OpenMode }>();
  private nextHandle = 1n;

  constructor(share?: FakeWin32) {
    this.tree = share ? share.tree : { nodes: new Map(), locks: new Map(), holds: new Map(), writers: new Map(), nextIndex: 100n, clock: { ms: 1_000_000 } };
    if (share) { this.sid = share.sid; this.name = share.name; this.folders = { ...share.folders }; }
    else {
      this.mkdir('C:\\', 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
      this.mkdir('C:\\Users', 'O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)');
      this.mkdir('C:\\Users\\Ada', PROFILE_SDDL);
      this.mkdir('C:\\ProgramData', PROGRAM_DATA_SDDL);
    }
  }

  get now(): number { return this.tree.clock.ms; }

  /** The descriptor a new object gets: an SDDL with its own owner keeps it; otherwise this process's SID owns it. */
  private created(sddl: string | undefined): string {
    return sddl?.startsWith('O:') ? sddl : `O:${this.sid}${sddl ?? ''}`;
  }

  /**
   * The key with the links on the way followed, as Windows follows a reparse point in the middle of a path;
   * the last component too with `final` (a plain open; every mode here opens the last component itself).
   */
  private follow(k: string, final: boolean): string {
    for (let hop = 0; hop < 32; hop += 1) {
      const parts = k.split('\\').filter((x, i) => i === 0 || x !== '');
      let next: string | null = null;
      for (let i = 1; i <= parts.length; i += 1) {
        if (i === parts.length && !final) break;
        const prefix = i === 1 ? `${parts[0]}\\` : parts.slice(0, i).join('\\');
        const n = this.tree.nodes.get(prefix);
        if (n?.reparse && n.target) {
          const rest = parts.slice(i);
          next = rest.length ? `${n.target.replace(/\\$/, '')}\\${rest.join('\\')}` : n.target;
          break;
        }
      }
      if (next === null) return k;
      k = next;
    }
    throw new Win32Error('CreateFileW', 1921);
  }

  // -- set-up helpers -------------------------------------------------------

  mkdir(p: string, sddl: string, opts: { reparse?: boolean; target?: string } = {}): void {
    this.tree.nodes.set(keyOf(p), { kind: 'dir', bytes: new Uint8Array(), sddl, reparse: opts.reparse === true || opts.target !== undefined, links: 1, index: this.tree.nextIndex++, ...(opts.target ? { target: keyOf(opts.target) } : {}) });
  }

  writeFile(p: string, text: string | Uint8Array, sddl: string, opts: { reparse?: boolean; links?: number } = {}): void {
    this.tree.nodes.set(keyOf(p), { kind: 'file', bytes: typeof text === 'string' ? Buffer.from(text, 'utf8') : text, sddl, reparse: opts.reparse === true, links: opts.links ?? 1, index: this.tree.nextIndex++ });
  }

  node(p: string): Node | undefined { return this.tree.nodes.get(keyOf(p)); }
  text(p: string): string | null { const n = this.node(p); return n ? Buffer.from(n.bytes).toString('utf8') : null; }
  sddlOf(p: string): string | null { return this.node(p)?.sddl ?? null; }
  exists(p: string): boolean { return this.tree.nodes.has(keyOf(p)); }
  list(dir: string): string[] {
    const d = this.follow(keyOf(dir), true);
    return [...this.tree.nodes.keys()].filter((k) => parentKey(k) === d).map((k) => k.slice(d.length + 1));
  }

  /** The OS releasing everything this process held (`TerminateProcess`). */
  die(): void {
    for (const h of [...this.handles.keys()]) this.close(h);
  }

  // -- Win32 ----------------------------------------------------------------

  currentUserSid(): string { this.calls.push({ op: 'currentUserSid' }); return this.sid; }
  currentUserName(): string { this.calls.push({ op: 'currentUserName' }); return this.name; }
  knownFolder(id: KnownFolder): string { this.calls.push({ op: 'knownFolder', path: id }); return this.folders[id]; }

  open(p: string, mode: Win32OpenMode, sddl?: string): Win32Handle | null {
    this.calls.push({ op: 'open', path: p, mode, ...(sddl ? { sddl } : {}) });
    const k = this.follow(keyOf(p), false);
    const parent = parentKey(k);
    const parentNode = parent ? this.tree.nodes.get(parent) : undefined;
    let node = this.tree.nodes.get(k);
    // Read sharing only. A `read-hold` fails while a handle can write the file, and nothing can open it for
    // writing (or change its DACL) while one is held, as `CreateFileW`'s share modes enforce.
    const holds = (this.tree.holds ??= new Map());
    const writers = (this.tree.writers ??= new Map());
    if (mode === 'read-hold') {
      if (!node) return null;
      if ((writers.get(k) ?? 0) > 0) throw new Win32Error('CreateFileW(read-hold)', WIN32_ERROR.SHARING_VIOLATION);
    } else if (mode !== 'query' && (holds.get(k) ?? 0) > 0) throw new Win32Error(`CreateFileW(${mode})`, WIN32_ERROR.SHARING_VIOLATION);
    if (mode === 'query' || mode === 'write-dac' || mode === 'read-hold') {
      if (!node) return null;
    } else if (mode === 'create-new') {
      if (node) throw new Win32Error('CreateFileW(create-new)', WIN32_ERROR.FILE_EXISTS);
      if (!parentNode || parentNode.kind !== 'dir') throw new Win32Error('CreateFileW(create-new)', WIN32_ERROR.PATH_NOT_FOUND);
      node = { kind: 'file', bytes: new Uint8Array(), sddl: this.created(sddl), reparse: false, links: 1, index: this.tree.nextIndex++ };
      this.tree.nodes.set(k, node);
    } else if (!node) {
      if (!parentNode || parentNode.kind !== 'dir') throw new Win32Error(`CreateFileW(${mode})`, WIN32_ERROR.PATH_NOT_FOUND);
      node = { kind: 'file', bytes: new Uint8Array(), sddl: this.created(sddl), reparse: false, links: 1, index: this.tree.nextIndex++ };
      this.tree.nodes.set(k, node);
    }
    const h = this.nextHandle++;
    this.handles.set(h, { key: k, mode });
    if (mode === 'read-hold') holds.set(k, (holds.get(k) ?? 0) + 1);
    else if (mode !== 'query') writers.set(k, (writers.get(k) ?? 0) + 1);
    return h;
  }

  /** `ReadFile` from the start of a handle. */
  readHandle(h: Win32Handle, maxBytes: number): Uint8Array {
    const { key, node } = this.nodeOf(h);
    this.calls.push({ op: 'readHandle', path: key });
    if (node.kind !== 'file') throw new Win32Error('ReadFile', WIN32_ERROR.ACCESS_DENIED);
    return node.bytes.slice(0, Math.min(node.bytes.length, maxBytes));
  }

  /** Whether `p` is held by a `read-hold` handle of any process sharing this tree. */
  isHeld(p: string): boolean { return (this.tree.holds?.get(keyOf(p)) ?? 0) > 0; }

  private nodeOf(h: Win32Handle): { key: string; mode: Win32OpenMode; node: Node } {
    const e = this.handles.get(h);
    if (!e) throw new Win32Error('handle', 6);
    const node = this.tree.nodes.get(e.key);
    if (!node) throw new Win32Error('handle', 6);
    return { ...e, node };
  }

  info(h: Win32Handle): Win32FileInfo {
    const { node } = this.nodeOf(h);
    return {
      attributes: (node.kind === 'dir' ? FILE_ATTRIBUTE.DIRECTORY : 0x20) | (node.reparse ? FILE_ATTRIBUTE.REPARSE_POINT : 0),
      links: node.links,
      size: node.bytes.length,
      volumeSerial: 0x1234abcd,
      fileIndex: node.index,
      sddl: node.sddl,
    };
  }

  setDacl(h: Win32Handle, sddl: string): void {
    const { key, mode, node } = this.nodeOf(h);
    this.calls.push({ op: 'setDacl', path: key, sddl });
    if (mode !== 'write-dac') throw new Win32Error('SetSecurityInfo', WIN32_ERROR.ACCESS_DENIED);
    node.sddl = withDacl(node.sddl, sddl);
  }

  write(h: Win32Handle, bytes: Uint8Array): void {
    const { key, mode, node } = this.nodeOf(h);
    this.calls.push({ op: 'write', path: key, bytes: bytes.length });
    if (this.failWrites) throw new Win32Error('WriteFile', 112);
    if (mode !== 'create-new' && mode !== 'append') throw new Win32Error('WriteFile', WIN32_ERROR.ACCESS_DENIED);
    const out = new Uint8Array(node.bytes.length + bytes.length);
    out.set(node.bytes, 0);
    out.set(bytes, node.bytes.length);
    node.bytes = out;
  }

  flush(h: Win32Handle): void { this.calls.push({ op: 'flush', path: this.nodeOf(h).key }); }

  close(h: Win32Handle): void {
    const e = this.handles.get(h);
    if (!e) return;
    this.calls.push({ op: 'close', path: e.key });
    const held = this.tree.locks.get(e.key);
    // Closing a handle releases its locks (the OS does the same when the process dies).
    if (held && held.owner === this && held.handle === h) this.tree.locks.delete(e.key);
    const count = e.mode === 'read-hold' ? this.tree.holds : e.mode !== 'query' ? this.tree.writers : undefined;
    if (count) { const n = (count.get(e.key) ?? 1) - 1; if (n > 0) count.set(e.key, n); else count.delete(e.key); }
    this.handles.delete(h);
  }

  tryLock(h: Win32Handle): boolean {
    const { key } = this.nodeOf(h);
    const held = this.tree.locks.get(key);
    if (held && !(held.owner === this && held.handle === h)) { this.calls.push({ op: 'tryLock-busy', path: key }); return false; }
    this.tree.locks.set(key, { owner: this, handle: h });
    this.calls.push({ op: 'lock', path: key });
    return true;
  }

  unlock(h: Win32Handle): void {
    const { key } = this.nodeOf(h);
    const held = this.tree.locks.get(key);
    if (held && held.owner === this && held.handle === h) this.tree.locks.delete(key);
    this.calls.push({ op: 'unlock', path: key });
  }

  createDirectory(p: string, sddl: string): boolean {
    this.calls.push({ op: 'createDirectory', path: p, sddl });
    const k = this.follow(keyOf(p), false);
    if (this.tree.nodes.has(k)) return false;
    const parent = parentKey(k);
    if (!parent || !this.tree.nodes.has(parent)) throw new Win32Error('CreateDirectoryW', WIN32_ERROR.PATH_NOT_FOUND);
    this.tree.nodes.set(k, { kind: 'dir', bytes: new Uint8Array(), sddl: this.created(sddl), reparse: false, links: 1, index: this.tree.nextIndex++ });
    return true;
  }

  moveReplace(from: string, to: string): void {
    this.calls.push({ op: 'moveReplace', path: to });
    if (this.sharingViolations > 0) { this.sharingViolations -= 1; throw new Win32Error('MoveFileExW', WIN32_ERROR.SHARING_VIOLATION); }
    if (this.moveError !== null) throw new Win32Error('MoveFileExW', this.moveError);
    const f = this.follow(keyOf(from), false);
    const t = this.follow(keyOf(to), false);
    if (this.isHeld(from) || this.isHeld(to)) throw new Win32Error('MoveFileExW', WIN32_ERROR.SHARING_VIOLATION);
    // A running image is never replaced.
    if (this.isRunning(to)) throw new Win32Error('MoveFileExW', WIN32_ERROR.ACCESS_DENIED);
    const node = this.tree.nodes.get(f);
    if (!node) throw new Win32Error('MoveFileExW', WIN32_ERROR.FILE_NOT_FOUND);
    // A rename keeps the file object, its security descriptor included.
    this.tree.nodes.set(t, node);
    this.tree.nodes.delete(f);
  }

  /**
   * `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`. An existing `to` fails with `ERROR_ALREADY_EXISTS`; a
   * running image (`runImage`) may be renamed, as Windows lets a running `.exe` be renamed.
   */
  moveNoReplace(from: string, to: string): void {
    this.calls.push({ op: 'moveNoReplace', path: to });
    if (this.noReplaceSharingViolations > 0) { this.noReplaceSharingViolations -= 1; throw new Win32Error('MoveFileExW', WIN32_ERROR.SHARING_VIOLATION); }
    if (this.noReplaceError !== null) { const code = this.noReplaceError(from, to); if (code !== null) throw new Win32Error('MoveFileExW', code); }
    const f = this.follow(keyOf(from), false);
    const t = this.follow(keyOf(to), false);
    const node = this.tree.nodes.get(f);
    if (!node) throw new Win32Error('MoveFileExW', WIN32_ERROR.FILE_NOT_FOUND);
    if (this.tree.nodes.has(t)) throw new Win32Error('MoveFileExW', WIN32_ERROR.ALREADY_EXISTS);
    if (this.isHeld(from)) throw new Win32Error('MoveFileExW', WIN32_ERROR.SHARING_VIOLATION);
    // A folder moves with everything in it (MoveFileExW renames a directory on the same volume).
    if (node.kind === 'dir' && !node.reparse) {
      for (const [k, n] of [...this.tree.nodes.entries()]) {
        if (!k.startsWith(`${f}\\`)) continue;
        this.tree.nodes.set(`${t}${k.slice(f.length)}`, n);
        this.tree.nodes.delete(k);
      }
    }
    this.tree.nodes.set(t, node);
    this.tree.nodes.delete(f);
  }

  /** The next `moveNoReplace` calls that fail with a sharing violation (an antivirus scanner's handle). */
  noReplaceSharingViolations = 0;
  /** A code for a `moveNoReplace(from, to)` to fail with, or null to let it run. */
  noReplaceError: ((from: string, to: string) => number | null) | null = null;

  /** A process starts from `p` (its image stays mapped until `stopImage`); the file object is tracked, so a rename keeps it running. */
  runImage(p: string): void {
    const n = this.node(p);
    if (!n) throw new Error(`fake-win32: no file ${p}`);
    (this.tree.images ??= new Set()).add(n);
  }

  /** The last process running from `p` exited. */
  stopImage(p: string): void {
    const n = this.node(p);
    if (n) this.tree.images?.delete(n);
  }

  /** Whether a process runs from the file at `p`. */
  isRunning(p: string): boolean {
    const n = this.node(p);
    return n !== undefined && (this.tree.images?.has(n) ?? false);
  }

  deleteFile(p: string): void {
    this.calls.push({ op: 'deleteFile', path: p });
    if (this.isHeld(p)) throw new Win32Error('DeleteFileW', WIN32_ERROR.SHARING_VIOLATION);
    // A running image cannot be deleted (Windows answers ERROR_ACCESS_DENIED).
    if (this.isRunning(p)) throw new Win32Error('DeleteFileW', WIN32_ERROR.ACCESS_DENIED);
    const k = this.follow(keyOf(p), false);
    if (this.tree.nodes.get(k)?.kind === 'dir' && !this.tree.nodes.get(k)?.reparse) throw new Win32Error('DeleteFileW', WIN32_ERROR.ACCESS_DENIED);
    if (!this.tree.nodes.delete(k)) throw new Win32Error('DeleteFileW', WIN32_ERROR.FILE_NOT_FOUND);
  }

  

  /** `RemoveDirectoryW`: a link is removed itself (never its target); a real folder only when it is empty. */
  removeDirectory(p: string): void {
    this.calls.push({ op: 'removeDirectory', path: p });
    const k = this.follow(keyOf(p), false);
    const node = this.tree.nodes.get(k);
    if (!node) throw new Win32Error('RemoveDirectoryW', WIN32_ERROR.FILE_NOT_FOUND);
    if (node.kind !== 'dir') throw new Win32Error('RemoveDirectoryW', 267);
    if (!node.reparse && [...this.tree.nodes.keys()].some((x) => x.startsWith(`${k}\\`))) throw new Win32Error('RemoveDirectoryW', 145);
    this.tree.nodes.delete(k);
  }

  /** `SetSecurityInfo(OWNER_SECURITY_INFORMATION)` on the path itself (a link is not followed). */
  setOwner(p: string, sid: string): void {
    this.calls.push({ op: 'setOwner', path: p, sddl: sid });
    const k = this.follow(keyOf(p), false);
    const node = this.tree.nodes.get(k);
    if (!node) throw new Win32Error('SetSecurityInfo', WIN32_ERROR.FILE_NOT_FOUND);
    const owner = sid === 'S-1-5-32-544' ? 'BA' : sid;
    node.sddl = /^O:/.test(node.sddl) ? node.sddl.replace(/^O:[^:]*?(?=[GDS]:|$)/, `O:${owner}`) : `O:${owner}${node.sddl}`;
  }

  /** `GetFinalPathNameByHandleW` (`VOLUME_NAME_DOS`): the handle's path with every link followed, `\\?\` first. */
  finalPathOf(h: Win32Handle): string {
    const e = this.handles.get(h);
    if (!e) throw new Win32Error('GetFinalPathNameByHandleW', 6);
    return `\\\\?\\${this.follow(e.key, true)}`;
  }

  /** `MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)`: recorded; the restart is `reboot()`. */
  deleteAtReboot(p: string): void {
    this.calls.push({ op: 'deleteAtReboot', path: p });
    (this.tree.pendingDeletes ??= []).push(keyOf(p));
  }

  /** The files registered for deletion at the next restart (keys). */
  get pendingDeletes(): readonly string[] { return this.tree.pendingDeletes ?? []; }

  /** The restart: the registered deletions run in order (a folder only when it is empty by then). */
  reboot(): void {
    this.tree.images?.clear();
    for (const k of this.tree.pendingDeletes ?? []) {
      const n = this.tree.nodes.get(k);
      if (!n) continue;
      if (n.kind === 'dir' && [...this.tree.nodes.keys()].some((x) => x.startsWith(`${k}\\`))) continue;
      this.tree.nodes.delete(k);
    }
    this.tree.pendingDeletes = [];
  }

  /** Every key under a folder (for tests that check what is left). */
  keysUnder(dir: string): string[] {
    const d = keyOf(dir);
    return [...this.tree.nodes.keys()].filter((k) => k === d || k.startsWith(`${d}\\`)).sort();
  }

  readFile(p: string, maxBytes: number, fromEnd: boolean): Uint8Array | null {
    const node = this.tree.nodes.get(this.follow(keyOf(p), true));
    if (!node) return null;
    if (node.kind !== 'file') throw new Win32Error('ReadFile', WIN32_ERROR.ACCESS_DENIED);
    const b = node.bytes;
    const n = Math.min(b.length, maxBytes);
    return fromEnd ? b.slice(b.length - n) : b.slice(0, n);
  }

  sleep(ms: number): void {
    this.tree.clock.ms += Math.max(1, ms);
    this.onSleep?.(ms);
  }
}
