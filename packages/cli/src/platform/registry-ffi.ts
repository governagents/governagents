/**
 * The Windows registry over `bun:ffi`: `RegistryApi` (`./registry-windows.ts`). Loaded by dynamic
 * import on a Windows host only, so nothing on macOS or Linux evaluates `bun:ffi` here and the coverage measured there
 * is not diluted. Live: the `windows` CI job and the managed Windows VM run it.
 *
 * Every signature, constant and structure layout is Microsoft's (learn.microsoft.com/windows/win32/api/winreg and
 * /api/sddl, read 2026-10-20; x64): `RegGetValueW` (`RRF_RT_ANY | RRF_NOEXPAND | RRF_SUBKEY_WOW6464KEY`), `RegOpenKeyExW`,
 * `RegEnumValueW`, `RegQueryInfoKeyW`, `RegCreateKeyExW` (`REG_OPTION_NON_VOLATILE`, `KEY_SET_VALUE | KEY_WOW64_64KEY`),
 * `RegSetValueExW`, `RegDeleteKeyValueW`, `RegDeleteKeyExW` (`KEY_WOW64_64KEY`), `RegGetKeySecurity`, `RegCloseKey`
 * (advapi32) and `ConvertSecurityDescriptorToStringSecurityDescriptorW` (`SDDL_REVISION_1`, owner and DACL). The
 * predefined keys are `(HKEY)(ULONG_PTR)((LONG)0x80000002)` (HKLM) and `0x80000001` (HKCU), so on x64 they are the
 * sign-extended `0xFFFFFFFF80000002` and `0xFFFFFFFF80000001`. A string value's data is UTF-16LE, ended by a null; a
 * `REG_MULTI_SZ` ends each string with a null and the list with one more.
 */
import { dlopen, FFIType, toArrayBuffer, type Pointer } from 'bun:ffi';
import { Win32Error } from './windows';
import type { RegHive, RegistryApi, RegValue } from './registry-windows';

const u32 = FFIType.u32;
const i32 = FFIType.i32;
const u64 = FFIType.u64;
const ptr = FFIType.ptr;

const HKEY: Record<RegHive, bigint> = { HKLM: 0xffffffff80000002n, HKCU: 0xffffffff80000001n };
const KEY_QUERY_VALUE = 0x0001;
const KEY_SET_VALUE = 0x0002;
const KEY_READ = 0x20019;
const READ_CONTROL = 0x20000;
const KEY_WOW64_64KEY = 0x0100;
const REG_OPTION_NON_VOLATILE = 0;
const RRF_RT_ANY = 0x0000ffff;
const RRF_NOEXPAND = 0x10000000;
const RRF_SUBKEY_WOW6464KEY = 0x00010000;
const OWNER_SECURITY_INFORMATION = 0x1;
const DACL_SECURITY_INFORMATION = 0x4;
const SDDL_REVISION_1 = 1;
const ERROR_SUCCESS = 0;
const ERROR_FILE_NOT_FOUND = 2;
const ERROR_MORE_DATA = 234;
const ERROR_NO_MORE_ITEMS = 259;
const TYPE = { REG_SZ: 1, REG_EXPAND_SZ: 2, REG_BINARY: 3, REG_DWORD: 4, REG_MULTI_SZ: 7, REG_QWORD: 11 } as const;

let libs: ReturnType<typeof open> | null = null;
function open() {
  const advapi32 = dlopen('advapi32.dll', {
    RegGetValueW: { args: [u64, ptr, ptr, u32, ptr, ptr, ptr], returns: i32 },
    RegOpenKeyExW: { args: [u64, ptr, u32, u32, ptr], returns: i32 },
    RegEnumValueW: { args: [u64, u32, ptr, ptr, ptr, ptr, ptr, ptr], returns: i32 },
    RegQueryInfoKeyW: { args: [u64, ptr, ptr, ptr, ptr, ptr, ptr, ptr, ptr, ptr, ptr, ptr], returns: i32 },
    RegCreateKeyExW: { args: [u64, ptr, u32, ptr, u32, u32, ptr, ptr, ptr], returns: i32 },
    RegSetValueExW: { args: [u64, ptr, u32, u32, ptr, u32], returns: i32 },
    RegDeleteKeyValueW: { args: [u64, ptr, ptr], returns: i32 },
    RegDeleteKeyExW: { args: [u64, ptr, u32, u32], returns: i32 },
    RegGetKeySecurity: { args: [u64, u32, ptr, ptr], returns: i32 },
    RegCloseKey: { args: [u64], returns: i32 },
    ConvertSecurityDescriptorToStringSecurityDescriptorW: { args: [ptr, u32, u32, ptr, ptr], returns: i32 },
  });
  const kernel32 = dlopen('kernel32.dll', { LocalFree: { args: [u64], returns: u64 }, GetLastError: { args: [], returns: u32 } });
  return { a: advapi32.symbols, k: kernel32.symbols };
}
const lib = () => (libs ??= open());
const wide = (s: string): Buffer => Buffer.from(`${s}\0`, 'utf16le');
const check = (op: string, rc: number): void => { if (rc !== ERROR_SUCCESS) throw new Win32Error(op, rc >>> 0); };

function withKey<T>(hive: RegHive, key: string, access: number, fn: (h: bigint) => T): T | null {
  const { a } = lib();
  const out = new BigUint64Array(1);
  const rc = a.RegOpenKeyExW(HKEY[hive], wide(key), 0, access | KEY_WOW64_64KEY, out);
  if (rc === ERROR_FILE_NOT_FOUND) return null;
  check('RegOpenKeyExW', rc);
  try { return fn(out[0]!); } finally { a.RegCloseKey(out[0]!); }
}

function decode(type: number, data: Buffer): RegValue {
  const text = () => data.toString('utf16le').replace(/\0+$/, '');
  switch (type) {
    case TYPE.REG_SZ: return { type: 'REG_SZ', data: text() };
    case TYPE.REG_EXPAND_SZ: return { type: 'REG_EXPAND_SZ', data: text() };
    case TYPE.REG_MULTI_SZ: {
      const all = data.toString('utf16le').replace(/\0\0$/, '').replace(/\0$/, '');
      return { type: 'REG_MULTI_SZ', data: all === '' ? [] : all.split('\0') };
    }
    case TYPE.REG_DWORD: return { type: 'REG_DWORD', data: data.length >= 4 ? data.readUInt32LE(0) : 0 };
    case TYPE.REG_QWORD: return { type: 'REG_QWORD', data: data.length >= 8 ? data.readBigUInt64LE(0).toString() : '0' };
    default: return { type: 'REG_BINARY', data: data.toString('hex') };
  }
}

function encode(v: RegValue): { type: number; data: Buffer } {
  switch (v.type) {
    case 'REG_SZ': case 'REG_EXPAND_SZ': return { type: TYPE[v.type], data: Buffer.from(`${v.data}\0`, 'utf16le') };
    case 'REG_MULTI_SZ': {
      if (v.data.some((s) => s.includes('\0'))) throw new Error('a REG_MULTI_SZ string cannot hold a null');
      return { type: TYPE.REG_MULTI_SZ, data: Buffer.from(`${v.data.map((s) => `${s}\0`).join('')}\0`, 'utf16le') };
    }
    case 'REG_DWORD': { const b = Buffer.alloc(4); b.writeUInt32LE(v.data >>> 0, 0); return { type: TYPE.REG_DWORD, data: b }; }
    case 'REG_QWORD': { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v.data), 0); return { type: TYPE.REG_QWORD, data: b }; }
    default: return { type: TYPE.REG_BINARY, data: Buffer.from(v.data, 'hex') };
  }
}

/** The registry calls on this Windows host. */
export function loadRegistryApi(): RegistryApi {
  if (process.platform !== 'win32') throw new Error(`the registry is Windows only, not ${process.platform}`);
  const { a, k } = lib();
  return {
    get(hive, key, name) {
      let size = 512;
      for (let i = 0; i < 4; i += 1) {
        const data = Buffer.alloc(size);
        const cb = new Uint32Array([size]);
        const type = new Uint32Array(1);
        const rc = a.RegGetValueW(HKEY[hive], wide(key), wide(name), RRF_RT_ANY | RRF_NOEXPAND | RRF_SUBKEY_WOW6464KEY, type, data, cb);
        if (rc === ERROR_FILE_NOT_FOUND) return null;
        if (rc === ERROR_MORE_DATA) { size = cb[0]! + 16; continue; }
        check('RegGetValueW', rc);
        return decode(type[0]!, data.subarray(0, cb[0]!));
      }
      throw new Error(`RegGetValueW: ${hive}\\${key} ${name} kept growing`);
    },
    names(hive, key) {
      return withKey(hive, key, KEY_READ, (h) => {
        const out: string[] = [];
        for (let i = 0; i < 100_000; i += 1) {
          const name = Buffer.alloc(16384 * 2 + 2);
          const len = new Uint32Array([16384]);
          const rc = a.RegEnumValueW(h, i, name, len, null, null, null, null);
          if (rc === ERROR_NO_MORE_ITEMS) break;
          check('RegEnumValueW', rc);
          out.push(name.subarray(0, len[0]! * 2).toString('utf16le'));
        }
        return out;
      });
    },
    set(hive, key, name, value) {
      const out = new BigUint64Array(1);
      const disposition = new Uint32Array(1);
      check('RegCreateKeyExW', a.RegCreateKeyExW(HKEY[hive], wide(key), 0, null, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE | KEY_WOW64_64KEY, null, out, disposition));
      try {
        const e = encode(value);
        check('RegSetValueExW', a.RegSetValueExW(out[0]!, wide(name), 0, e.type, e.data, e.data.length));
      } finally { a.RegCloseKey(out[0]!); }
    },
    delete(hive, key, name) {
      const rc = a.RegDeleteKeyValueW(HKEY[hive], wide(key), wide(name));
      if (rc === ERROR_FILE_NOT_FOUND) return false;
      check('RegDeleteKeyValueW', rc);
      return true;
    },
    deleteKeyIfEmpty(hive, key) {
      const counts = withKey(hive, key, KEY_QUERY_VALUE, (h) => {
        const subkeys = new Uint32Array(1);
        const values = new Uint32Array(1);
        check('RegQueryInfoKeyW', a.RegQueryInfoKeyW(h, null, null, null, subkeys, null, null, values, null, null, null, null));
        return { subkeys: subkeys[0]!, values: values[0]! };
      });
      if (!counts || counts.subkeys > 0 || counts.values > 0) return false;
      const rc = a.RegDeleteKeyExW(HKEY[hive], wide(key), KEY_WOW64_64KEY, 0);
      if (rc === ERROR_FILE_NOT_FOUND) return false;
      check('RegDeleteKeyExW', rc);
      return true;
    },
    keySddl(hive, key) {
      return withKey(hive, key, READ_CONTROL, (h) => {
        const info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        const cb = new Uint32Array([0]);
        a.RegGetKeySecurity(h, info, null, cb);
        const sd = Buffer.alloc(Math.max(cb[0]!, 64));
        cb[0] = sd.length;
        check('RegGetKeySecurity', a.RegGetKeySecurity(h, info, sd, cb));
        const str = new BigUint64Array(1);
        const len = new Uint32Array(1);
        if (!a.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, info, str, len)) throw new Win32Error('ConvertSecurityDescriptorToStringSecurityDescriptorW', k.GetLastError());
        try {
          // `str` points at `len` UTF-16 code units (the null included).
          return Buffer.from(toArrayBuffer(Number(str[0]!) as Pointer, 0, len[0]! * 2)).toString('utf16le').replace(/\0+$/, '');
        } finally { k.LocalFree(str[0]!); }
      });
    },
  };
}
