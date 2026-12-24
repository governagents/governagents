/**
 * `Win32` (`./windows.ts`) over `bun:ffi`: calls into
 * `kernel32`, `advapi32`, `shell32` and `ole32`, each a KnownDLL, so
 * `LoadLibrary` takes it from System32 and never from the working directory.
 * Loaded by dynamic import only when `process.platform === 'win32'`
 * (`./host.ts`, `loadHostPlatform`), so nothing on macOS or Linux evaluates
 * it, and only the Windows CI job covers it.
 *
 * Every signature is Microsoft's (learn.microsoft.com/windows/win32/api, read
 * 2026-10-20): `CreateFileW`, `GetFileInformationByHandle`, `WriteFile`,
 * `ReadFile` (the `read-hold` handles),
 * `FlushFileBuffers`, `CloseHandle`, `LockFileEx`, `UnlockFileEx`,
 * `CreateDirectoryW`, `MoveFileExW`, `DeleteFileW`, `GetLastError`,
 * `LocalFree`, `Sleep`, `lstrlenW`, `GetCurrentProcess` (kernel32);
 * `OpenProcessToken`, `GetTokenInformation`, `ConvertSidToStringSidW`,
 * `LookupAccountSidW`, `GetSecurityInfo`, `SetSecurityInfo`,
 * `ConvertSecurityDescriptorToStringSecurityDescriptorW`,
 * `ConvertStringSecurityDescriptorToSecurityDescriptorW`,
 * `GetSecurityDescriptorDacl` (advapi32); `SHGetKnownFolderPath` (shell32);
 * `CoTaskMemFree` (ole32). Handles and pointers cross as 64-bit integers
 * (x64 only: This builds windows-x64 only); strings as
 * NUL-terminated UTF-16LE.
 *
 * `GetLastError` is read by the next
 * FFI call after the failing one, and a runtime call in between can leave 0
 * there: the calls whose code decides what happens next go through
 * `withLastError` (`./last-error`), which makes a failed call again then.
 */
import { dlopen, FFIType, toArrayBuffer, type Pointer } from 'bun:ffi';
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import type { DesktopCommand } from '../hook/notify';
import { withLastError } from './last-error';
import { cleanWindowsProcessParameters } from './notify-windows';
import { canonicalizeOwnerAlias } from './windows-acl';
import { KNOWN_FOLDER_GUIDS, Win32Error, WIN32_ERROR, type KnownFolder, type Win32, type Win32FileInfo, type Win32Handle, type Win32OpenMode } from './windows';

// winnt.h / fileapi.h / winbase.h / aclapi.h / sddl.h constants.
const GENERIC_READ = 0x80000000;
const GENERIC_WRITE = 0x40000000;
const READ_CONTROL = 0x00020000;
const WRITE_DAC = 0x00040000;
const SYNCHRONIZE = 0x00100000;
const FILE_READ_ATTRIBUTES = 0x0080;
const FILE_APPEND_DATA = 0x0004;
const FILE_SHARE_READ = 0x1;
const FILE_SHARE_WRITE = 0x2;
const FILE_SHARE_DELETE = 0x4;
const CREATE_NEW = 1;
const OPEN_EXISTING = 3;
const OPEN_ALWAYS = 4;
const FILE_ATTRIBUTE_NORMAL = 0x80;
const FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
const FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
const INVALID_HANDLE_VALUE = 0xffffffffffffffffn;
const TOKEN_DUPLICATE = 0x0002;
const TOKEN_IMPERSONATE = 0x0004;
const TOKEN_QUERY = 0x0008;
const TOKEN_USER_CLASS = 1;
const SE_FILE_OBJECT = 1;
const OWNER_SECURITY_INFORMATION = 0x1;
const DACL_SECURITY_INFORMATION = 0x4;
const PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
const SDDL_REVISION_1 = 1;
const LOCKFILE_FAIL_IMMEDIATELY = 0x1;
const LOCKFILE_EXCLUSIVE_LOCK = 0x2;
const MOVEFILE_REPLACE_EXISTING = 0x1;
const MOVEFILE_WRITE_THROUGH = 0x8;
const ERROR_IO_PENDING = 997;
const ERROR_HANDLE_EOF = 38;

const u32 = FFIType.u32;
const i32 = FFIType.i32;
const u64 = FFIType.u64;
const ptr = FFIType.ptr;
const VOID = FFIType.void;

function libraries() {
  const kernel32 = dlopen('kernel32.dll', {
    GetCurrentProcess: { args: [], returns: u64 },
    CreateProcessW: { args: [ptr, ptr, ptr, ptr, i32, u32, ptr, ptr, ptr, ptr], returns: i32 },
    CreateFileW: { args: [ptr, u32, u32, ptr, u32, u32, u64], returns: u64 },
    GetFileInformationByHandle: { args: [u64, ptr], returns: i32 },
    WriteFile: { args: [u64, ptr, u32, ptr, ptr], returns: i32 },
    ReadFile: { args: [u64, ptr, u32, ptr, ptr], returns: i32 },
    FlushFileBuffers: { args: [u64], returns: i32 },
    CloseHandle: { args: [u64], returns: i32 },
    LockFileEx: { args: [u64, u32, u32, u32, u32, ptr], returns: i32 },
    UnlockFileEx: { args: [u64, u32, u32, u32, ptr], returns: i32 },
    CreateDirectoryW: { args: [ptr, ptr], returns: i32 },
    MoveFileExW: { args: [ptr, ptr, u32], returns: i32 },
    DeleteFileW: { args: [ptr], returns: i32 },
    GetLastError: { args: [], returns: u32 },
    LocalFree: { args: [u64], returns: u64 },
    Sleep: { args: [u32], returns: VOID },
    lstrlenW: { args: [ptr], returns: i32 },
  });
  const advapi32 = dlopen('advapi32.dll', {
    OpenProcessToken: { args: [u64, u32, ptr], returns: i32 },
    GetTokenInformation: { args: [u64, u32, ptr, u32, ptr], returns: i32 },
    ConvertSidToStringSidW: { args: [u64, ptr], returns: i32 },
    ConvertStringSidToSidW: { args: [ptr, ptr], returns: i32 },
    LookupAccountSidW: { args: [ptr, u64, ptr, ptr, ptr, ptr, ptr], returns: i32 },
    GetSecurityInfo: { args: [u64, u32, u32, ptr, ptr, ptr, ptr, ptr], returns: u32 },
    SetSecurityInfo: { args: [u64, u32, u32, u64, u64, u64, u64], returns: u32 },
    ConvertSecurityDescriptorToStringSecurityDescriptorW: { args: [u64, u32, u32, ptr, ptr], returns: i32 },
    ConvertStringSecurityDescriptorToSecurityDescriptorW: { args: [ptr, u32, ptr, ptr], returns: i32 },
    GetSecurityDescriptorDacl: { args: [u64, ptr, ptr, ptr], returns: i32 },
  });
  const shell32 = dlopen('shell32.dll', { SHGetKnownFolderPath: { args: [ptr, u32, u64, ptr], returns: i32 } });
  const ole32 = dlopen('ole32.dll', { CoTaskMemFree: { args: [u64], returns: VOID } });
  return { k: kernel32.symbols, a: advapi32.symbols, s: shell32.symbols, o: ole32.symbols };
}

/** A NUL-terminated UTF-16LE string. */
const wide = (s: string): Buffer => Buffer.from(`${s}\0`, 'utf16le');

/** A KNOWNFOLDERID as its 16 bytes (Data1 LE, Data2 LE, Data3 LE, Data4). */
function guidBytes(g: string): Buffer {
  const hex = g.replace(/-/g, '');
  const b = Buffer.alloc(16);
  b.writeUInt32LE(Number.parseInt(hex.slice(0, 8), 16), 0);
  b.writeUInt16LE(Number.parseInt(hex.slice(8, 12), 16), 4);
  b.writeUInt16LE(Number.parseInt(hex.slice(12, 16), 16), 6);
  for (let i = 0; i < 8; i += 1) b[8 + i] = Number.parseInt(hex.slice(16 + 2 * i, 18 + 2 * i), 16);
  return b;
}

const big = (v: bigint | number): bigint => (typeof v === 'bigint' ? v : BigInt(v));

/** `Win32` over `bun:ffi`. The DLLs are opened on the first call. */
export function loadWin32(): Win32 {
  const lib = libraries();
  const { k, a, s, o } = lib;
  const lastError = () => k.GetLastError();
  const fail = (op: string): never => { throw new Win32Error(op, lastError()); };
  /** A call that returns a BOOL and changes nothing when it fails. */
  const codeOfCall = (call: () => number): { ok: boolean; code: number } => {
    const r = withLastError(call, (v) => v !== 0, lastError);
    return { ok: r.result !== 0, code: r.code };
  };
  const mustSucceed = (op: string, call: () => number): void => {
    const r = codeOfCall(call);
    if (!r.ok) throw new Win32Error(op, r.code);
  };

  const readWide = (p: bigint): string => {
    if (p === 0n) return '';
    const at = Number(p) as Pointer;
    const n = k.lstrlenW(at);
    return n > 0 ? Buffer.from(toArrayBuffer(at, 0, n * 2)).toString('utf16le') : '';
  };

  /** Run `fn` with the binary security descriptor of `sddl`, freed afterwards. */
  const withSd = <T>(sddl: string, fn: (psd: bigint) => T): T => {
    const out = new BigUint64Array(1);
    if (!a.ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl), SDDL_REVISION_1, out, null)) fail('ConvertStringSecurityDescriptorToSecurityDescriptorW');
    try { return fn(out[0]!); } finally { k.LocalFree(out[0]!); }
  };

  const securityAttributes = (psd: bigint): Buffer => {
    // SECURITY_ATTRIBUTES on x64: DWORD nLength, (pad), LPVOID lpSecurityDescriptor, BOOL bInheritHandle, (pad).
    const sa = Buffer.alloc(24);
    sa.writeUInt32LE(24, 0);
    sa.writeBigUInt64LE(psd, 8);
    sa.writeUInt32LE(0, 16);
    return sa;
  };

  const processToken = (access: number): bigint => {
    const out = new BigUint64Array(1);
    if (!a.OpenProcessToken(big(k.GetCurrentProcess()), access, out)) fail('OpenProcessToken');
    return out[0]!;
  };

  /** The SID Windows abbreviates to `LA` on this computer (its built-in Administrator account), or null when it cannot say. */
  let localAdmin: string | null | undefined;
  const localAdminSid = (): string | null => {
    if (localAdmin !== undefined) return localAdmin;
    localAdmin = null;
    const psid = new BigUint64Array(1);
    if (!a.ConvertStringSidToSidW(wide('LA'), psid)) return null;
    try {
      const text = new BigUint64Array(1);
      if (a.ConvertSidToStringSidW(psid[0]!, text)) try { localAdmin = readWide(text[0]!); } finally { k.LocalFree(text[0]!); }
    } finally { k.LocalFree(psid[0]!); }
    return localAdmin;
  };

  /** The process token's TOKEN_USER, and its SID pointer (into the returned buffer, which must stay alive). */
  const tokenUser = (): { buf: Buffer; psid: bigint } => {
    const token = processToken(TOKEN_QUERY);
    try {
      const buf = Buffer.alloc(512);
      const ret = new Uint32Array(1);
      if (!a.GetTokenInformation(token, TOKEN_USER_CLASS, buf, buf.length, ret)) fail('GetTokenInformation');
      return { buf, psid: buf.readBigUInt64LE(0) };
    } finally {
      k.CloseHandle(token);
    }
  };

  const MODES: Readonly<Record<Win32OpenMode, { access: number; share: number; disposition: number }>> = {
    query: { access: READ_CONTROL | FILE_READ_ATTRIBUTES, share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, disposition: OPEN_EXISTING },
    'write-dac': { access: READ_CONTROL | FILE_READ_ATTRIBUTES | WRITE_DAC, share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, disposition: OPEN_EXISTING },
    'create-new': { access: (GENERIC_WRITE | READ_CONTROL | FILE_READ_ATTRIBUTES) >>> 0, share: 0, disposition: CREATE_NEW },
    append: { access: FILE_APPEND_DATA | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, disposition: OPEN_ALWAYS },
    lock: { access: (GENERIC_READ | GENERIC_WRITE | READ_CONTROL) >>> 0, share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, disposition: OPEN_ALWAYS },
    // `governagents exec` holds the files it hashed with read sharing only, so none can be written, renamed or deleted.
    'read-hold': { access: (GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES) >>> 0, share: FILE_SHARE_READ, disposition: OPEN_EXISTING },
  };

  return {
    currentUserSid() {
      const { buf, psid } = tokenUser();
      const out = new BigUint64Array(1);
      if (!a.ConvertSidToStringSidW(psid, out)) fail('ConvertSidToStringSidW');
      try { return readWide(out[0]!); } finally { k.LocalFree(out[0]!); void buf; }
    },
    currentUserName() {
      const { buf, psid } = tokenUser();
      const name = Buffer.alloc(512);
      const domain = Buffer.alloc(512);
      const nameLen = new Uint32Array([256]);
      const domainLen = new Uint32Array([256]);
      const use = new Uint32Array(1);
      if (!a.LookupAccountSidW(null, psid, name, nameLen, domain, domainLen, use)) fail('LookupAccountSidW');
      void buf;
      return name.subarray(0, nameLen[0]! * 2).toString('utf16le');
    },
    knownFolder(id: KnownFolder) {
      // The process token names the user, so the folder is resolved for that account, not from this process's environment.
      const token = processToken(TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE);
      const out = new BigUint64Array(1);
      try {
        const hr = s.SHGetKnownFolderPath(guidBytes(KNOWN_FOLDER_GUIDS[id]), 0, token, out);
        if (hr !== 0) throw new Win32Error(`SHGetKnownFolderPath(${id})`, hr >>> 0);
        return readWide(out[0]!);
      } finally {
        // "The calling process is responsible for freeing this resource ... whether SHGetKnownFolderPath succeeds or not."
        o.CoTaskMemFree(out[0]!);
        k.CloseHandle(token);
      }
    },
    open(path: string, mode: Win32OpenMode, sddl?: string): Win32Handle | null {
      const m = MODES[mode];
      const flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | (mode === 'create-new' ? FILE_ATTRIBUTE_NORMAL : 0);
      const call = (sa: Buffer | null) => withLastError(() => big(k.CreateFileW(wide(path), m.access, m.share, sa, m.disposition, flags, 0n)), (h) => h !== INVALID_HANDLE_VALUE, lastError);
      const r = sddl && mode !== 'query' && mode !== 'write-dac' && mode !== 'read-hold' ? withSd(sddl, (psd) => call(securityAttributes(psd))) : call(null);
      if (r.result !== INVALID_HANDLE_VALUE) return r.result;
      if ((mode === 'query' || mode === 'write-dac' || mode === 'read-hold') && (r.code === WIN32_ERROR.FILE_NOT_FOUND || r.code === WIN32_ERROR.PATH_NOT_FOUND)) return null;
      throw new Win32Error(`CreateFileW(${mode})`, r.code);
    },
    info(h: Win32Handle): Win32FileInfo {
      // BY_HANDLE_FILE_INFORMATION: attributes 0, three FILETIMEs 4-27, volume serial 28, size high 32, size low 36,
      // links 40, index high 44, index low 48 (52 bytes).
      const bhfi = Buffer.alloc(52);
      if (!k.GetFileInformationByHandle(h, bhfi)) fail('GetFileInformationByHandle');
      const psd = new BigUint64Array(1);
      const owner = new BigUint64Array(1);
      const rc = a.GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, owner, null, null, null, psd);
      if (rc !== 0) throw new Win32Error('GetSecurityInfo', rc);
      let sddl: string;
      try {
        const str = new BigUint64Array(1);
        const len = new Uint32Array(1);
        if (!a.ConvertSecurityDescriptorToStringSecurityDescriptorW(psd[0]!, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, str, len)) fail('ConvertSecurityDescriptorToStringSecurityDescriptorW');
        try {
          const ownerText = new BigUint64Array(1);
          if (!a.ConvertSidToStringSidW(owner[0]!, ownerText)) fail('ConvertSidToStringSidW(owner)');
          try { sddl = canonicalizeOwnerAlias(readWide(str[0]!), readWide(ownerText[0]!), localAdminSid); } finally { k.LocalFree(ownerText[0]!); }
        } finally { k.LocalFree(str[0]!); }
      } finally {
        k.LocalFree(psd[0]!);
      }
      return {
        attributes: bhfi.readUInt32LE(0),
        volumeSerial: bhfi.readUInt32LE(28),
        size: bhfi.readUInt32LE(32) * 0x1_0000_0000 + bhfi.readUInt32LE(36),
        links: bhfi.readUInt32LE(40),
        fileIndex: (BigInt(bhfi.readUInt32LE(44)) << 32n) | BigInt(bhfi.readUInt32LE(48)),
        sddl,
      };
    },
    setDacl(h: Win32Handle, sddl: string) {
      withSd(sddl, (psd) => {
        const present = new Int32Array(1);
        const dacl = new BigUint64Array(1);
        const defaulted = new Int32Array(1);
        if (!a.GetSecurityDescriptorDacl(psd, present, dacl, defaulted)) fail('GetSecurityDescriptorDacl');
        if (!present[0]) throw new Error('the descriptor has no DACL');
        const rc = a.SetSecurityInfo(h, SE_FILE_OBJECT, (DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION) >>> 0, 0n, 0n, dacl[0]!, 0n);
        if (rc !== 0) throw new Win32Error('SetSecurityInfo', rc);
      });
    },
    write(h: Win32Handle, bytes: Uint8Array) {
      const written = new Uint32Array(1);
      let at = 0;
      while (at < bytes.length) {
        const chunk = bytes.subarray(at, Math.min(bytes.length, at + 0x1000_0000));
        if (!k.WriteFile(h, chunk, chunk.length, written, null)) fail('WriteFile');
        if (written[0] === 0) throw new Win32Error('WriteFile', 0);
        at += written[0]!;
      }
    },
    readHandle(h: Win32Handle, maxBytes: number) {
      // From offset 0 whatever was read before: on a handle opened without FILE_FLAG_OVERLAPPED, `ReadFile` with an
      // OVERLAPPED reads at its Offset/OffsetHigh (x64 layout: Internal, InternalHigh, Offset at 16, OffsetHigh at 20,
      // hEvent; 32 bytes). Past the end it fails with ERROR_HANDLE_EOF (38) or reads 0 bytes.
      const out = Buffer.alloc(Math.max(0, maxBytes));
      const got = new Uint32Array(1);
      let at = 0;
      while (at < out.length) {
        const chunk = out.subarray(at, Math.min(out.length, at + 0x100_0000));
        const overlapped = Buffer.alloc(32);
        overlapped.writeUInt32LE(at % 0x1_0000_0000, 16);
        overlapped.writeUInt32LE(Math.floor(at / 0x1_0000_0000), 20);
        const r = codeOfCall(() => k.ReadFile(h, chunk, chunk.length, got, overlapped));
        if (!r.ok) {
          if (r.code === ERROR_HANDLE_EOF) break;
          throw new Win32Error('ReadFile', r.code);
        }
        if (got[0] === 0) break;
        at += got[0]!;
      }
      return new Uint8Array(out.subarray(0, at));
    },
    flush(h: Win32Handle) {
      if (!k.FlushFileBuffers(h)) fail('FlushFileBuffers');
    },
    close(h: Win32Handle) {
      k.CloseHandle(h);
    },
    tryLock(h: Win32Handle) {
      const overlapped = Buffer.alloc(32);
      const r = codeOfCall(() => k.LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, overlapped));
      if (r.ok) return true;
      if (r.code === WIN32_ERROR.LOCK_VIOLATION || r.code === ERROR_IO_PENDING) return false;
      throw new Win32Error('LockFileEx', r.code);
    },
    unlock(h: Win32Handle) {
      const overlapped = Buffer.alloc(32);
      if (!k.UnlockFileEx(h, 0, 1, 0, overlapped)) fail('UnlockFileEx');
    },
    createDirectory(path: string, sddl: string) {
      return withSd(sddl, (psd) => {
        const r = codeOfCall(() => k.CreateDirectoryW(wide(path), securityAttributes(psd)));
        if (r.ok) return true;
        if (r.code === WIN32_ERROR.ALREADY_EXISTS) return false;
        throw new Win32Error('CreateDirectoryW', r.code);
      });
    },
    moveReplace(from: string, to: string) {
      mustSucceed('MoveFileExW', () => k.MoveFileExW(wide(from), wide(to), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH));
    },
    moveNoReplace(from: string, to: string) {
      // No MOVEFILE_REPLACE_EXISTING, so an existing `to` fails the call instead of being replaced.
      mustSucceed('MoveFileExW', () => k.MoveFileExW(wide(from), wide(to), MOVEFILE_WRITE_THROUGH));
    },
    deleteFile(path: string) {
      mustSucceed('DeleteFileW', () => k.DeleteFileW(wide(path)));
    },
    readFile(path: string, maxBytes: number, fromEnd: boolean) {
      let fd: number;
      try { fd = openSync(path, 'r'); } catch (err) { if ((err as { code?: string }).code === 'ENOENT') return null; throw err; }
      try {
        const size = fstatSync(fd).size;
        const length = Math.min(size, maxBytes);
        const start = fromEnd ? size - length : 0;
        const buf = Buffer.alloc(length);
        let read = 0;
        while (read < length) {
          const n = readSync(fd, buf, read, length - read, start + read);
          if (n <= 0) break;
          read += n;
        }
        return buf.subarray(0, read);
      } finally {
        closeSync(fd);
      }
    },
    sleep(ms: number) {
      k.Sleep(Math.max(0, Math.floor(ms)));
    },
  };
}


let processLibraries: ReturnType<typeof libraries> | undefined;
/** A detached toast with exactly the caller's environment and no inherited handles or console. */
export function spawnCleanWindowsProcess(cmd: DesktopCommand): void {
  const input = cleanWindowsProcessParameters(cmd);
  const { k } = processLibraries ??= libraries();
  // x64 STARTUPINFOW and PROCESS_INFORMATION (the only Windows release target).
  const startup = Buffer.alloc(104);
  startup.writeUInt32LE(startup.length, 0);
  startup.writeUInt32LE(1, 60); // STARTF_USESHOWWINDOW; wShowWindow remains SW_HIDE (0).
  const info = Buffer.alloc(24);
  if (!k.CreateProcessW(input.application, input.commandLine, null, null, 0, 0x08000400, input.environment, input.cwd, startup, info)) throw new Win32Error('CreateProcessW', k.GetLastError());
  // CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT. No wait or inherited stdio.
  k.CloseHandle(info.readBigUInt64LE(8));
  k.CloseHandle(info.readBigUInt64LE(0));
}
