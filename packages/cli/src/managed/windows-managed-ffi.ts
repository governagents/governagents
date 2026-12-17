/**
 * The Windows managed installer's machine over `bun:ffi`: the `Win32` and platform, the service control manager, and the calls the installer adds. Loaded by dynamic import only on a Windows host
 * (`../commands/install.ts`, `../commands/uninstall.ts`, `doctor`), so nothing on macOS or Linux evaluates `bun:ffi`
 * here and the coverage measured there is not diluted. Live: the `windows` CI job and the clean VMs run it.
 *
 * Every signature, constant and structure layout is Microsoft's (learn.microsoft.com/windows/win32/api, read
 * 2026-10-20; x64): `RemoveDirectoryW` (removes a directory junction or symbolic link itself), `GetFinalPathNameByHandleW`
 * (`FILE_NAME_NORMALIZED | VOLUME_NAME_DOS`), `MoveFileExW` with `MOVEFILE_DELAY_UNTIL_REBOOT` and a NULL target
 * (deletion at the next restart; an administrator or SYSTEM only), `ExpandEnvironmentStringsW` (kernel32);
 * `OpenProcessToken`, `GetTokenInformation(TokenElevation)`, `CheckTokenMembership` with a NULL token (the thread's
 * effective token), `ConvertStringSidToSidW`, `LookupAccountSidW`, `RegOpenKeyExW` on `HKEY_LOCAL_MACHINE`
 * (`KEY_READ | KEY_WOW64_64KEY`), `RegEnumKeyExW`, `RegGetValueW` (`RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ |
 * RRF_NOEXPAND`, expanded here), `RegCloseKey` (advapi32). `HKEY_LOCAL_MACHINE` is `(HKEY)(ULONG_PTR)((LONG)0x80000002)`,
 * so on x64 it is the sign-extended `0xFFFFFFFF80000002`. The sign-in task goes through `schtasks.exe` from
 * `FOLDERID_System` by its absolute path (`/Create /TN … /XML … /RU SYSTEM /F`, `/Delete /TN … /F`, `/Query /TN … /XML`).
 */
import { dlopen, FFIType } from 'bun:ffi';
import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import * as nodePath from 'node:path';
import { loadScmApi } from '../daemon/windows-ffi';
import { loadWin32 } from '../platform/win32-ffi';
import { loadRegistryApi } from '../platform/registry-ffi';
import { windowsPlatform, Win32Error, type Win32Handle } from '../platform/windows';
import { SID } from '../platform/windows-acl';
import type { ElevatedApi } from './windows-elevated';
import type { EnrollTaskApi, WindowsManagedHost } from './windows-install';
import { authenticodeProblem, powershellAuthenticode } from '../release/update-windows';
import { spawnNoShell } from '../release/update-windows-host';
import { WINDOWS_PUBLISHER_SUBJECT } from '../release/windows-publisher';

const W = nodePath.win32;
const u32 = FFIType.u32;
const i32 = FFIType.i32;
const u64 = FFIType.u64;
const ptr = FFIType.ptr;

const MOVEFILE_DELAY_UNTIL_REBOOT = 0x4;
const TOKEN_QUERY = 0x0008;
const TOKEN_ELEVATION_CLASS = 20;
const HKEY_LOCAL_MACHINE = 0xffffffff80000002n;
const KEY_READ = 0x20019;
const KEY_WOW64_64KEY = 0x0100;
const RRF_RT_REG_SZ = 0x2;
const RRF_RT_REG_EXPAND_SZ = 0x4;
const RRF_NOEXPAND = 0x10000000;
const ERROR_SUCCESS = 0;
const ERROR_NO_MORE_ITEMS = 259;
const ERROR_MORE_DATA = 234;
const PROFILE_LIST = 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList';

let libs: ReturnType<typeof open> | null = null;
function open() {
  const kernel32 = dlopen('kernel32.dll', {
    RemoveDirectoryW: { args: [ptr], returns: i32 },
    GetFinalPathNameByHandleW: { args: [u64, ptr, u32, u32], returns: u32 },
    MoveFileExW: { args: [ptr, ptr, u32], returns: i32 },
    ExpandEnvironmentStringsW: { args: [ptr, ptr, u32], returns: u32 },
    GetCurrentProcess: { args: [], returns: u64 },
    CloseHandle: { args: [u64], returns: i32 },
    GetLastError: { args: [], returns: u32 },
    LocalFree: { args: [u64], returns: u64 },
    CreateFileW: { args: [ptr, u32, u32, ptr, u32, u32, u64], returns: u64 },
  });
  const advapi32 = dlopen('advapi32.dll', {
    OpenProcessToken: { args: [u64, u32, ptr], returns: i32 },
    GetTokenInformation: { args: [u64, u32, ptr, u32, ptr], returns: i32 },
    CheckTokenMembership: { args: [u64, u64, ptr], returns: i32 },
    ConvertStringSidToSidW: { args: [ptr, ptr], returns: i32 },
    LookupAccountSidW: { args: [ptr, u64, ptr, ptr, ptr, ptr, ptr], returns: i32 },
    // Taking ownership of a runtime folder a user created under ProgramData.
    LookupPrivilegeValueW: { args: [ptr, ptr, ptr], returns: i32 },
    AdjustTokenPrivileges: { args: [u64, i32, ptr, u32, ptr, ptr], returns: i32 },
    SetSecurityInfo: { args: [u64, u32, u32, u64, u64, u64, u64], returns: u32 },
    RegOpenKeyExW: { args: [u64, ptr, u32, u32, ptr], returns: i32 },
    RegEnumKeyExW: { args: [u64, u32, ptr, ptr, ptr, ptr, ptr, ptr], returns: i32 },
    RegGetValueW: { args: [u64, ptr, ptr, u32, ptr, ptr, ptr], returns: i32 },
    RegCloseKey: { args: [u64], returns: i32 },
  });
  return { k: kernel32.symbols, a: advapi32.symbols };
}
const lib = () => (libs ??= open());
const wide = (s: string): Buffer => Buffer.from(`${s}\0`, 'utf16le');
const big = (v: bigint | number): bigint => (typeof v === 'bigint' ? v : BigInt(v));
const fail = (op: string): never => { throw new Win32Error(op, lib().k.GetLastError()); };
const fromWide = (b: Buffer, chars: number): string => b.subarray(0, chars * 2).toString('utf16le');

/** The calls the installer adds to the `Win32`. */
export function loadElevatedApi(): ElevatedApi {
  const { k } = lib();
  return {
    removeDirectory(path) { if (!k.RemoveDirectoryW(wide(path))) fail('RemoveDirectoryW'); },
    finalPath(handle: Win32Handle) {
      let size = 1024;
      for (let i = 0; i < 3; i += 1) {
        const buf = Buffer.alloc(size * 2);
        const n = k.GetFinalPathNameByHandleW(handle, buf, size, 0);
        if (n === 0) fail('GetFinalPathNameByHandleW');
        if (n < size) return fromWide(buf, n);
        size = n + 1;
      }
      throw new Error('GetFinalPathNameByHandleW: the path kept growing');
    },
    deleteAtReboot(path) { if (!k.MoveFileExW(wide(path), null, MOVEFILE_DELAY_UNTIL_REBOOT)) fail('MoveFileExW(DELAY_UNTIL_REBOOT)'); },
    list(dir) { try { return readdirSync(dir); } catch { return null; } },
    takeOwnership(path) { takeOwnershipOf(path); },
  };
}

// CreateFileW, AdjustTokenPrivileges and SetSecurityInfo (learn.microsoft.com, read 2026-10-20).
const WRITE_OWNER = 0x80000;
const READ_CONTROL = 0x20000;
const FILE_SHARE_ALL = 0x7;
const OPEN_EXISTING = 3;
const FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
const FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
const INVALID_HANDLE = 0xffffffffffffffffn;
const TOKEN_ADJUST_PRIVILEGES = 0x0020;
const SE_PRIVILEGE_ENABLED = 0x2;
const SE_FILE_OBJECT = 1;
const OWNER_SECURITY_INFORMATION = 0x1;
let privileged = false;

/** `SeTakeOwnershipPrivilege` and `SeRestorePrivilege` on this process's token (an elevated token holds both, disabled). */
function enableOwnershipPrivileges(): void {
  if (privileged) return;
  const { k, a } = lib();
  const token = new BigUint64Array(1);
  if (!a.OpenProcessToken(big(k.GetCurrentProcess()), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, token)) fail('OpenProcessToken');
  try {
    for (const name of ['SeTakeOwnershipPrivilege', 'SeRestorePrivilege']) {
      // TOKEN_PRIVILEGES: PrivilegeCount (4), then one LUID_AND_ATTRIBUTES (LUID 8, Attributes 4).
      const tp = Buffer.alloc(16);
      tp.writeUInt32LE(1, 0);
      if (!a.LookupPrivilegeValueW(null, wide(name), tp.subarray(4, 12))) fail(`LookupPrivilegeValueW(${name})`);
      tp.writeUInt32LE(SE_PRIVILEGE_ENABLED, 12);
      if (!a.AdjustTokenPrivileges(token[0]!, 0, tp, 0, null, null)) fail(`AdjustTokenPrivileges(${name})`);
    }
  } finally { k.CloseHandle(token[0]!); }
  privileged = true;
}

function takeOwnershipOf(path: string): void {
  const { k, a } = lib();
  enableOwnershipPrivileges();
  const h = big(k.CreateFileW(wide(path), WRITE_OWNER | READ_CONTROL, FILE_SHARE_ALL, null, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, 0n));
  if (h === INVALID_HANDLE) fail(`CreateFileW(${path}, WRITE_OWNER)`);
  const psid = new BigUint64Array(1);
  try {
    if (!a.ConvertStringSidToSidW(wide(SID.ADMINISTRATORS), psid)) fail('ConvertStringSidToSidW');
    const rc = a.SetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, psid[0]!, 0n, 0n, 0n);
    if (rc !== 0) throw new Win32Error('SetSecurityInfo(OWNER)', rc >>> 0);
  } finally {
    if (psid[0]) k.LocalFree(psid[0]!);
    k.CloseHandle(h);
  }
}

/** `TokenElevation` of this process, and `CheckTokenMembership` for `BUILTIN\Administrators`. */
function tokenFacts(): { elevated: boolean; administrators: boolean } {
  const { k, a } = lib();
  const token = new BigUint64Array(1);
  if (!a.OpenProcessToken(big(k.GetCurrentProcess()), TOKEN_QUERY, token)) fail('OpenProcessToken');
  let elevated = false;
  try {
    const elevation = new Uint32Array(1);
    const ret = new Uint32Array(1);
    if (!a.GetTokenInformation(token[0]!, TOKEN_ELEVATION_CLASS, elevation, 4, ret)) fail('GetTokenInformation(TokenElevation)');
    elevated = elevation[0] !== 0;
  } finally { k.CloseHandle(token[0]!); }
  const psid = new BigUint64Array(1);
  if (!a.ConvertStringSidToSidW(wide(SID.ADMINISTRATORS), psid)) fail('ConvertStringSidToSidW');
  try {
    const member = new Int32Array(1);
    // A NULL token: the thread's effective token (CheckTokenMembership duplicates the primary token when not impersonating).
    if (!a.CheckTokenMembership(0n, psid[0]!, member)) fail('CheckTokenMembership');
    return { elevated, administrators: member[0] !== 0 };
  } finally { k.LocalFree(psid[0]!); }
}

function expand(value: string): string {
  const { k } = lib();
  const src = wide(value);
  let size = Math.max(260, value.length + 1);
  for (let i = 0; i < 3; i += 1) {
    const buf = Buffer.alloc(size * 2);
    const n = k.ExpandEnvironmentStringsW(src, buf, size);
    if (n === 0) fail('ExpandEnvironmentStringsW');
    if (n <= size) return fromWide(buf, n - 1);
    size = n;
  }
  return value;
}

/** The profiles under `HKLM\…\ProfileList` and their `ProfileImagePath`, expanded. */
function profileList(): Array<{ sid: string; profilePath: string | null }> {
  const { a } = lib();
  const key = new BigUint64Array(1);
  const rc = a.RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(PROFILE_LIST), 0, KEY_READ | KEY_WOW64_64KEY, key);
  if (rc !== ERROR_SUCCESS) throw new Win32Error('RegOpenKeyExW(ProfileList)', rc >>> 0);
  const out: Array<{ sid: string; profilePath: string | null }> = [];
  try {
    for (let i = 0; i < 10_000; i += 1) {
      const name = Buffer.alloc(512);
      const len = new Uint32Array([256]);
      const r = a.RegEnumKeyExW(key[0]!, i, name, len, null, null, null, null);
      if (r === ERROR_NO_MORE_ITEMS) break;
      if (r !== ERROR_SUCCESS) throw new Win32Error('RegEnumKeyExW', r >>> 0);
      const sid = fromWide(name, len[0]!);
      let profilePath: string | null = null;
      const data = Buffer.alloc(2048);
      const cb = new Uint32Array([data.length]);
      const type = new Uint32Array(1);
      const g = a.RegGetValueW(key[0]!, wide(sid), wide('ProfileImagePath'), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, type, data, cb);
      if (g === ERROR_SUCCESS && cb[0]! >= 2) profilePath = expand(fromWide(data, cb[0]! / 2).replace(/\0+$/, ''));
      else if (g !== ERROR_SUCCESS && g !== ERROR_MORE_DATA) profilePath = null;
      out.push({ sid, profilePath: profilePath && W.isAbsolute(profilePath) ? profilePath : null });
    }
  } finally { a.RegCloseKey(key[0]!); }
  return out;
}

function lookupSid(sid: string): { name: string; domain: string } | null {
  const { a, k } = lib();
  const psid = new BigUint64Array(1);
  if (!a.ConvertStringSidToSidW(wide(sid), psid)) return null;
  try {
    const name = Buffer.alloc(512);
    const domain = Buffer.alloc(512);
    const nameLen = new Uint32Array([256]);
    const domainLen = new Uint32Array([256]);
    const use = new Uint32Array(1);
    if (!a.LookupAccountSidW(null, psid[0]!, name, nameLen, domain, domainLen, use)) return null;
    return { name: fromWide(name, nameLen[0]!), domain: fromWide(domain, domainLen[0]!) };
  } finally { k.LocalFree(psid[0]!); }
}

/** The sign-in task through `schtasks.exe` from `FOLDERID_System`, with no shell and a minimal environment. */
export function schtasksApi(systemDir: string): EnrollTaskApi {
  const exe = W.join(systemDir, 'schtasks.exe');
  const root = W.dirname(systemDir);
  const run = (args: string[]) => {
    const r = spawnSync(exe, args, { encoding: 'utf8', timeout: 60_000, windowsHide: true, env: { SystemRoot: root, windir: root }, cwd: systemDir, stdio: ['ignore', 'pipe', 'pipe'] });
    return { status: r.status, stdout: r.stdout ?? '', stderr: (r.stderr ?? '').trim().slice(0, 300), error: r.error };
  };
  return {
    register(name, xmlFile) {
      const r = run(['/Create', '/TN', name, '/XML', xmlFile, '/RU', 'SYSTEM', '/F']);
      return r.status === 0 ? { ok: true } : { ok: false, detail: r.error ? r.error.message : `schtasks /Create exited ${r.status}${r.stderr ? `: ${r.stderr}` : ''}` };
    },
    remove(name) {
      if (run(['/Query', '/TN', name]).status !== 0) return { ok: true, removed: false };
      const r = run(['/Delete', '/TN', name, '/F']);
      return r.status === 0 ? { ok: true, removed: true } : { ok: false, detail: `schtasks /Delete exited ${r.status}${r.stderr ? `: ${r.stderr}` : ''}` };
    },
    query(name) {
      const r = run(['/Query', '/TN', name, '/XML']);
      return r.status === 0 ? r.stdout : null;
    },
  };
}

/** The managed installer's machine on this Windows host. */
export async function windowsManagedHost(): Promise<WindowsManagedHost> {
  if (process.platform !== 'win32') throw new Error(`the Windows managed install runs on Windows only, not ${process.platform}`);
  const win32 = loadWin32();
  const platform = windowsPlatform({ win32 });
  const authenticode = powershellAuthenticode({ systemDir: platform.systemDir(), home: platform.homeDir(), localAppData: platform.localAppDataDir(), spawn: spawnNoShell });
  return {
    win32,
    platform,
    api: loadElevatedApi(),
    token: () => { const t = tokenFacts(); return { ...t, system: platform.userSid() === SID.SYSTEM }; },
    profiles: profileList,
    lookupSid,
    scm: loadScmApi(),
    tasks: schtasksApi(platform.systemDir()),
    // VS Code's policies and Claude Code's policy value.
    registry: loadRegistryApi(),
    authenticateReleaseFile: (file) => WINDOWS_PUBLISHER_SUBJECT ? authenticodeProblem(authenticode(file), WINDOWS_PUBLISHER_SUBJECT) : 'this build has no pinned Windows publisher',
  };
}
