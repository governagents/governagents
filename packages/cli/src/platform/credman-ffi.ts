/**
 * `CredManApi` (`./credman-windows.ts`) over `bun:ffi`: `CredWriteW`, `CredReadW`,
 * `CredEnumerateW`, `CredDeleteW` and `CredFree` from `advapi32` (a KnownDLL, so `LoadLibrary` takes it from System32),
 * and `GetLastError` and `lstrlenW` from `kernel32`. Loaded by dynamic import only on `win32` (`loadCredManApi`), so
 * nothing on macOS or Linux evaluates it; only the Windows job covers it (live).
 *
 * Every signature is Microsoft's (learn.microsoft.com/windows/win32/api/wincred, read 2026-10-20):
 *
 *   BOOL CredWriteW(PCREDENTIALW Credential, DWORD Flags);
 *   BOOL CredReadW(LPCWSTR TargetName, DWORD Type, DWORD Flags, PCREDENTIALW *Credential);
 *   BOOL CredEnumerateW(LPCWSTR Filter, DWORD Flags, DWORD *Count, PCREDENTIALW **Credential);
 *   BOOL CredDeleteW(LPCWSTR TargetName, DWORD Type, DWORD Flags);
 *   void CredFree(PVOID Buffer);
 *
 * `CREDENTIALW` on x64 (80 bytes): Flags 0, Type 4, TargetName 8, Comment 16, LastWritten (FILETIME) 24,
 * CredentialBlobSize 32, CredentialBlob 40, Persist 48, AttributeCount 52, Attributes 56, TargetAlias 64,
 * UserName 72. x64 only (5.1 builds windows-x64 only). A credential the API returns is freed with
 * `CredFree`; the blob is copied out and the copy zeroed by the store once parsed.
 */
import { dlopen, FFIType, ptr as ptrOf, read, toArrayBuffer, type Pointer } from 'bun:ffi';
import type { CredManApi, CredManCredential } from './credman-windows';
import { withLastError } from './last-error';

const CRED_TYPE_GENERIC = 1;
const CRED_PERSIST_LOCAL_MACHINE = 2;
const ERROR_NOT_FOUND = 1168;
const CREDENTIALW_SIZE = 80;

const u32 = FFIType.u32;
const i32 = FFIType.i32;
const ptr = FFIType.ptr;
const VOID = FFIType.void;

/** A NUL-terminated UTF-16LE string. */
const wide = (s: string): Buffer => Buffer.from(`${s}\0`, 'utf16le');

export function loadCredManFfi(): CredManApi {
  const advapi32 = dlopen('advapi32.dll', {
    CredWriteW: { args: [ptr, u32], returns: i32 },
    CredReadW: { args: [ptr, u32, u32, ptr], returns: i32 },
    CredEnumerateW: { args: [ptr, u32, ptr, ptr], returns: i32 },
    CredDeleteW: { args: [ptr, u32, u32], returns: i32 },
    CredFree: { args: [ptr], returns: VOID },
  }).symbols;
  const kernel32 = dlopen('kernel32.dll', { GetLastError: { args: [], returns: u32 }, lstrlenW: { args: [ptr], returns: i32 } }).symbols;
  const failWith = (op: string, code: number): never => { throw new Error(`${op} failed (Win32 error ${code})`); };
  const fail = (op: string): never => failWith(op, kernel32.GetLastError());
  /** A failed call's `code` says why: "not found" is an answer here, not a failure. */
  const attempt = (call: () => number) => withLastError(call, (v) => v !== 0, () => kernel32.GetLastError());
  const readWide = (p: number): string => {
    if (!p) return '';
    const n = kernel32.lstrlenW(p as Pointer);
    return n > 0 ? Buffer.from(toArrayBuffer(p as Pointer, 0, n * 2)).toString('utf16le') : '';
  };
  const fromStruct = (at: number): CredManCredential => {
    const p = at as Pointer;
    const size = read.u32(p, 32);
    const blobAt = read.ptr(p, 40);
    const blob = size > 0 && blobAt ? new Uint8Array(new Uint8Array(toArrayBuffer(blobAt as Pointer, 0, size))) : new Uint8Array();
    return { target: readWide(read.ptr(p, 8)), comment: readWide(read.ptr(p, 16)), userName: readWide(read.ptr(p, 72)), blob };
  };
  return {
    write(cred) {
      const target = wide(cred.target);
      const comment = wide(cred.comment);
      const userName = wide(cred.userName);
      const blob = Buffer.from(cred.blob);
      const s = Buffer.alloc(CREDENTIALW_SIZE);
      s.writeUInt32LE(0, 0);
      s.writeUInt32LE(CRED_TYPE_GENERIC, 4);
      s.writeBigUInt64LE(BigInt(ptrOf(target)), 8);
      s.writeBigUInt64LE(BigInt(ptrOf(comment)), 16);
      s.writeUInt32LE(blob.length, 32);
      s.writeBigUInt64LE(blob.length ? BigInt(ptrOf(blob)) : 0n, 40);
      s.writeUInt32LE(CRED_PERSIST_LOCAL_MACHINE, 48);
      s.writeBigUInt64LE(BigInt(ptrOf(userName)), 72);
      try {
        if (!advapi32.CredWriteW(s, 0)) fail('CredWriteW');
      } finally {
        blob.fill(0);
        void target; void comment; void userName;
      }
    },
    read(targetName) {
      const out = new BigUint64Array(1);
      const r = attempt(() => advapi32.CredReadW(wide(targetName), CRED_TYPE_GENERIC, 0, out));
      if (!r.result) {
        if (r.code === ERROR_NOT_FOUND) return null;
        failWith('CredReadW', r.code);
      }
      const at = Number(out[0]!);
      try { return fromStruct(at); } finally { advapi32.CredFree(at as Pointer); }
    },
    list(prefix) {
      const count = new Uint32Array(1);
      const out = new BigUint64Array(1);
      const r = attempt(() => advapi32.CredEnumerateW(wide(`${prefix}*`), 0, count, out));
      if (!r.result) {
        if (r.code === ERROR_NOT_FOUND) return [];
        failWith('CredEnumerateW', r.code);
      }
      const arr = Number(out[0]!);
      try {
        const names: string[] = [];
        for (let i = 0; i < count[0]!; i += 1) {
          const cred = read.ptr(arr as Pointer, i * 8);
          if (cred && read.u32(cred as Pointer, 4) === CRED_TYPE_GENERIC) names.push(readWide(read.ptr(cred as Pointer, 8)));
        }
        return names;
      } finally {
        advapi32.CredFree(arr as Pointer);
      }
    },
    delete(targetName) {
      const r = attempt(() => advapi32.CredDeleteW(wide(targetName), CRED_TYPE_GENERIC, 0));
      if (r.result) return true;
      if (r.code === ERROR_NOT_FOUND) return false;
      return failWith('CredDeleteW', r.code);
    },
  };
}
