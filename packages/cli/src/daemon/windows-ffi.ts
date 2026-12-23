/**
 * `governagentsd`'s Windows calls over `bun:ffi`: the named pipe (`./windows-pipe.ts`), the process
 * table (`./windows-process.ts`), the service control manager (`../platform/service-windows.ts`,
 * `./windows-client.ts`) and the service dispatcher (`./windows-daemon.ts`). Loaded by dynamic import only when
 * `process.platform === 'win32'`, so nothing on macOS or Linux evaluates it, and only the Windows CI job covers it.
 *
 * Every signature, constant and structure layout is Microsoft's (learn.microsoft.com/windows/win32/api, read
 * 2026-10-20; x64 layouts): `CreateNamedPipeW`, `ConnectNamedPipe`, `DisconnectNamedPipe`,
 * `GetNamedPipeClientProcessId`, `GetNamedPipeServerProcessId`, `WaitNamedPipeW`, `CreateFileW` (with
 * `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`), `ReadFile`/`WriteFile` with an `OVERLAPPED` and a manual-reset
 * event (`CreateEventW`), `GetOverlappedResult`, `CancelIoEx`, `WaitForSingleObject`, `LocalAlloc`/`LocalFree` (the
 * `OVERLAPPED` and the I/O buffers live in native memory, so they stay put while an operation is pending),
 * `CreateToolhelp32Snapshot`, `Process32FirstW`/`Process32NextW` (`PROCESSENTRY32W`), `OpenProcess`
 * (`PROCESS_QUERY_LIMITED_INFORMATION`), `GetProcessTimes`, `QueryFullProcessImageNameW`, `OpenProcessToken`,
 * `GetTokenInformation` (`TokenUser`, `TokenElevation`), `ConvertSidToStringSidW` (kernel32, advapi32);
 * `OpenSCManagerW`, `CreateServiceW`, `OpenServiceW`, `ChangeServiceConfigW`, `ChangeServiceConfig2W` and
 * `QueryServiceConfig2W` (`SERVICE_CONFIG_FAILURE_ACTIONS`, `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`),
 * `QueryServiceConfigW`, `EnumServicesStatusExW`, `StartServiceW`, `ControlService`, `DeleteService`,
 * `CloseServiceHandle`, `StartServiceCtrlDispatcherW`, `RegisterServiceCtrlHandlerExW`, `SetServiceStatus`
 * (advapi32); `CreateThread`, `GetModuleHandleW`, `GetProcAddress`, `GetExitCodeThread` (kernel32).
 *
 * **Live (the Windows job).** The service dispatcher runs `StartServiceCtrlDispatcherW` on a native
 * thread of its own (`CreateThread` with the function as the thread's start routine; its one pointer argument and its
 * `BOOL` result fit `LPTHREAD_START_ROUTINE`), so the JavaScript thread keeps its event loop. Windows calls the service
 * main on a thread it creates and the control handler on the dispatcher thread: both are `JSCallback`s with
 * `threadsafe: true`, which Bun queues to the JavaScript thread. Whether those callbacks work there in the compiled
 * Bun 1.4 binary, and whether `RegisterServiceCtrlHandlerExW` called from the JavaScript thread (the service main
 * itself returns at once, which the ServiceMain reference allows) is accepted, is what the Windows job's service
 * suite checks. If it fails, the fallback is a small native service host, a second signed artefact. How `EnumServicesStatusExW` lists per-user instances (the user-service type bits are not in its table)
 * and which `QUERY_SERVICE_CONFIG` field names an instance's user are recorded on the clean VM.
 */
import { dlopen, FFIType, JSCallback, toArrayBuffer, type Pointer } from 'bun:ffi';
import { spawn, spawnSync } from 'node:child_process';
import * as nodePath from 'node:path';
import { withLastError } from '../platform/last-error';
import { POWERSHELL_UNDER_SYSTEM } from '../platform/notify-windows';
import type { FailureActions, ScmApi, ServiceConfig } from '../platform/service-windows';
import type { WindowsPlatform } from '../platform/windows';
import type { ScmClientApi, WindowsDaemonHost } from './windows-client';
import { accountNamesOf, managedInstallImage, startThrottle, userInstallImage } from './windows-client';
import type { ServiceDispatcher, ServiceStatus } from './windows-daemon';
import { PIPE_ERROR, type PipeClientApi, type PipeClientEnd, type PipeServerApi, type PipeServerEnd, type PipeServerIdentity } from './windows-pipe';
import type { SnapshotEntry, WindowsProcessApi } from './windows-process';

const W = nodePath.win32;

// winnt.h, winbase.h, namedpipeapi.h, tlhelp32.h, winsvc.h constants.
const GENERIC_READ = 0x80000000;
const GENERIC_WRITE = 0x40000000;
const OPEN_EXISTING = 3;
const FILE_FLAG_OVERLAPPED = 0x40000000;
const FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000;
const PIPE_ACCESS_DUPLEX = 0x3;
const PIPE_TYPE_BYTE = 0x0;
const PIPE_READMODE_BYTE = 0x0;
const PIPE_WAIT = 0x0;
const PIPE_REJECT_REMOTE_CLIENTS = 0x8;
const PIPE_UNLIMITED_INSTANCES = 255;
const SECURITY_SQOS_PRESENT = 0x00100000;
/** `SecurityIdentification << 16` (SECURITY_IMPERSONATION_LEVEL: Anonymous 0, Identification 1). */
const SECURITY_IDENTIFICATION = 0x00010000;
const INVALID_HANDLE_VALUE = 0xffffffffffffffffn;
const ERROR_IO_PENDING = 997;
const ERROR_IO_INCOMPLETE = 996;
const ERROR_OPERATION_ABORTED = 995;
const ERROR_MORE_DATA = 234;
const WAIT_OBJECT_0 = 0;
const WAIT_TIMEOUT = 258;
const LMEM_FIXED_ZEROINIT = 0x0040;
const PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
const TOKEN_QUERY = 0x0008;
const TOKEN_USER_CLASS = 1;
const TOKEN_ELEVATION_CLASS = 20;
const TH32CS_SNAPPROCESS = 0x2;
/** sizeof(PROCESSENTRY32W) on x64: th32ProcessID at 8, th32ParentProcessID at 32, szExeFile (WCHAR[260]) at 44. */
const PROCESSENTRY32W_SIZE = 568;
const SC_MANAGER_CONNECT = 0x1;
const SC_MANAGER_CREATE_SERVICE = 0x2;
const SC_MANAGER_ENUMERATE_SERVICE = 0x4;
const SERVICE_QUERY_CONFIG = 0x1;
const SERVICE_CHANGE_CONFIG = 0x2;
const SERVICE_QUERY_STATUS = 0x4;
const SERVICE_START = 0x10;
const SERVICE_STOP = 0x20;
const DELETE = 0x10000;
const SERVICE_ALL_ACCESS = 0xf01ff;
const SC_ENUM_PROCESS_INFO = 0;
/** SERVICE_WIN32 (0x30) with the per-user bits (0x40 template, 0x80 instance). */
const ENUM_TYPES = 0xf0;
const SERVICE_STATE_ALL = 0x3;
const SERVICE_RUNNING = 0x4;
const SERVICE_CONFIG_FAILURE_ACTIONS = 2;
const SERVICE_CONFIG_FAILURE_ACTIONS_FLAG = 4;
const SERVICE_CONTROL_STOP = 1;
const SERVICE_WIN32_OWN_PROCESS = 0x10;
const ERROR_SERVICE_NOT_ACTIVE = 1062;
const ERROR_SERVICE_DOES_NOT_EXIST = 1060;

const u32 = FFIType.u32;
const i32 = FFIType.i32;
const u64 = FFIType.u64;
const ptr = FFIType.ptr;
const VOID = FFIType.void;

/** An error with its Win32 code, as the pure modules read it (`{ code }`). */
export class Win32CallError extends Error {
  constructor(readonly op: string, readonly code: number) { super(`${op} failed (Win32 error ${code})`); this.name = 'Win32CallError'; }
}

let libs: ReturnType<typeof open> | null = null;
function open() {
  const kernel32 = dlopen('kernel32.dll', {
    CreateNamedPipeW: { args: [ptr, u32, u32, u32, u32, u32, u32, ptr], returns: u64 },
    ConnectNamedPipe: { args: [u64, ptr], returns: i32 },
    DisconnectNamedPipe: { args: [u64], returns: i32 },
    GetNamedPipeClientProcessId: { args: [u64, ptr], returns: i32 },
    GetNamedPipeServerProcessId: { args: [u64, ptr], returns: i32 },
    WaitNamedPipeW: { args: [ptr, u32], returns: i32 },
    CreateFileW: { args: [ptr, u32, u32, ptr, u32, u32, u64], returns: u64 },
    ReadFile: { args: [u64, ptr, u32, ptr, ptr], returns: i32 },
    WriteFile: { args: [u64, ptr, u32, ptr, ptr], returns: i32 },
    GetOverlappedResult: { args: [u64, ptr, ptr, i32], returns: i32 },
    CancelIoEx: { args: [u64, ptr], returns: i32 },
    CreateEventW: { args: [ptr, i32, i32, ptr], returns: u64 },
    WaitForSingleObject: { args: [u64, u32], returns: u32 },
    CloseHandle: { args: [u64], returns: i32 },
    GetLastError: { args: [], returns: u32 },
    LocalAlloc: { args: [u32, u64], returns: ptr },
    LocalFree: { args: [u64], returns: u64 },
    lstrlenW: { args: [ptr], returns: i32 },
    CreateToolhelp32Snapshot: { args: [u32, u32], returns: u64 },
    Process32FirstW: { args: [u64, ptr], returns: i32 },
    Process32NextW: { args: [u64, ptr], returns: i32 },
    OpenProcess: { args: [u32, i32, u32], returns: u64 },
    GetProcessTimes: { args: [u64, ptr, ptr, ptr, ptr], returns: i32 },
    QueryFullProcessImageNameW: { args: [u64, u32, ptr, ptr], returns: i32 },
    GetCurrentProcess: { args: [], returns: u64 },
    GetModuleHandleW: { args: [ptr], returns: u64 },
    GetProcAddress: { args: [u64, ptr], returns: u64 },
    CreateThread: { args: [ptr, u64, u64, u64, u32, ptr], returns: u64 },
    GetExitCodeThread: { args: [u64, ptr], returns: i32 },
  });
  const advapi32 = dlopen('advapi32.dll', {
    OpenProcessToken: { args: [u64, u32, ptr], returns: i32 },
    GetTokenInformation: { args: [u64, u32, ptr, u32, ptr], returns: i32 },
    ConvertSidToStringSidW: { args: [u64, ptr], returns: i32 },
    LookupAccountSidW: { args: [ptr, u64, ptr, ptr, ptr, ptr, ptr], returns: i32 },
    ConvertStringSecurityDescriptorToSecurityDescriptorW: { args: [ptr, u32, ptr, ptr], returns: i32 },
    OpenSCManagerW: { args: [ptr, ptr, u32], returns: u64 },
    CreateServiceW: { args: [u64, ptr, ptr, u32, u32, u32, u32, ptr, ptr, ptr, ptr, ptr, ptr], returns: u64 },
    OpenServiceW: { args: [u64, ptr, u32], returns: u64 },
    ChangeServiceConfigW: { args: [u64, u32, u32, u32, ptr, ptr, ptr, ptr, ptr, ptr, ptr], returns: i32 },
    ChangeServiceConfig2W: { args: [u64, u32, ptr], returns: i32 },
    QueryServiceConfigW: { args: [u64, ptr, u32, ptr], returns: i32 },
    QueryServiceConfig2W: { args: [u64, u32, ptr, u32, ptr], returns: i32 },
    EnumServicesStatusExW: { args: [u64, u32, u32, u32, ptr, u32, ptr, ptr, ptr, ptr], returns: i32 },
    StartServiceW: { args: [u64, u32, ptr], returns: i32 },
    ControlService: { args: [u64, u32, ptr], returns: i32 },
    DeleteService: { args: [u64], returns: i32 },
    CloseServiceHandle: { args: [u64], returns: i32 },
    RegisterServiceCtrlHandlerExW: { args: [ptr, ptr, ptr], returns: u64 },
    SetServiceStatus: { args: [u64, ptr], returns: i32 },
  });
  return { k: kernel32.symbols, a: advapi32.symbols };
}
const lib = () => (libs ??= open());
const lastError = () => lib().k.GetLastError();
const fail = (op: string): never => { throw new Win32CallError(op, lastError()); };
const wide = (s: string): Buffer => Buffer.from(`${s}\0`, 'utf16le');
const big = (v: bigint | number): bigint => (typeof v === 'bigint' ? v : BigInt(v));

function readWide(p: bigint | number | null): string {
  if (!p) return '';
  const at = Number(p) as Pointer;
  const n = lib().k.lstrlenW(at);
  return n > 0 ? Buffer.from(toArrayBuffer(at, 0, n * 2)).toString('utf16le') : '';
}

/** Native memory (`LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT)`), viewed as a Buffer; it stays where it is until `free`. */
class Native {
  readonly at: Pointer;
  readonly view: Buffer;
  constructor(readonly size: number) {
    const p = lib().k.LocalAlloc(LMEM_FIXED_ZEROINIT, BigInt(size));
    if (!p) fail('LocalAlloc');
    this.at = p as Pointer;
    this.view = Buffer.from(toArrayBuffer(this.at, 0, size));
  }
  free(): void { lib().k.LocalFree(BigInt(this.at)); }
}

/** An `OVERLAPPED` (32 bytes on x64: Internal, InternalHigh, Offset, OffsetHigh, hEvent at 24) with its own manual-reset event. */
class Overlapped {
  readonly mem = new Native(32);
  readonly event: bigint;
  pending = false;
  constructor() {
    this.event = big(lib().k.CreateEventW(null, 1, 0, null));
    if (this.event === 0n) { this.mem.free(); fail('CreateEventW'); }
    this.reset();
  }
  reset(): void { this.mem.view.fill(0, 0, 24); this.mem.view.writeBigUInt64LE(this.event, 24); }
  /** `GetOverlappedResult`: the bytes, null while pending, or a Win32 code. */
  result(h: bigint, wait: boolean): { n: number } | { error: number } | null {
    const n = new Uint32Array(1);
    if (lib().k.GetOverlappedResult(h, this.mem.at, n, wait ? 1 : 0)) { this.pending = false; return { n: n[0]! }; }
    const err = lastError();
    if (err === ERROR_IO_INCOMPLETE) return null;
    this.pending = false;
    return { error: err };
  }
  /** Cancels a pending operation and waits for it to end, so the memory can be freed. */
  cancel(h: bigint): void {
    if (!this.pending) return;
    lib().k.CancelIoEx(h, this.mem.at);
    this.result(h, true);
    this.pending = false;
  }
  free(): void { lib().k.CloseHandle(this.event); this.mem.free(); }
}

/** Run `fn` with SECURITY_ATTRIBUTES for `sddl` (the descriptor freed afterwards). */
function withSecurityAttributes<T>(sddl: string, fn: (sa: Buffer) => T): T {
  const { a, k } = lib();
  const out = new BigUint64Array(1);
  if (!a.ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl), 1, out, null)) fail('ConvertStringSecurityDescriptorToSecurityDescriptorW');
  try {
    const sa = Buffer.alloc(24);
    sa.writeUInt32LE(24, 0);
    sa.writeBigUInt64LE(out[0]!, 8);
    return fn(sa);
  } finally { k.LocalFree(out[0]!); }
}

// ---------------------------------------------------------------------------
// The pipe
// ---------------------------------------------------------------------------

const IO_BUFFER = 64 * 1024;

class ServerEnd implements PipeServerEnd {
  private readonly connectOv = new Overlapped();
  private readonly readOv = new Overlapped();
  private readonly writeOv = new Overlapped();
  private readonly readBuf = new Native(IO_BUFFER);
  private writeBuf: Native | null = null;
  private state: 'idle' | 'pending' | 'connected' = 'idle';
  private closed = false;
  constructor(private readonly h: bigint) {}

  pollConnect(): 'pending' | 'connected' {
    const { k } = lib();
    if (this.state === 'connected') return 'connected';
    if (this.state === 'idle') {
      this.connectOv.reset();
      if (k.ConnectNamedPipe(this.h, this.connectOv.mem.at)) { this.state = 'connected'; return 'connected'; }
      const err = lastError();
      if (err === PIPE_ERROR.PIPE_CONNECTED) { this.state = 'connected'; return 'connected'; }
      if (err !== ERROR_IO_PENDING) throw new Win32CallError('ConnectNamedPipe', err);
      this.connectOv.pending = true;
      this.state = 'pending';
      return 'pending';
    }
    const r = this.connectOv.result(this.h, false);
    if (r === null) return 'pending';
    if ('error' in r) throw new Win32CallError('ConnectNamedPipe', r.error);
    this.state = 'connected';
    return 'connected';
  }

  clientPid(): number {
    const out = new Uint32Array(1);
    if (!lib().k.GetNamedPipeClientProcessId(this.h, out)) fail('GetNamedPipeClientProcessId');
    return out[0]!;
  }

  pollRead(): Uint8Array | null | 'closed' {
    const { k } = lib();
    if (!this.readOv.pending) {
      this.readOv.reset();
      if (!k.ReadFile(this.h, this.readBuf.at, IO_BUFFER, null, this.readOv.mem.at)) {
        const err = lastError();
        if (err === PIPE_ERROR.BROKEN_PIPE || err === PIPE_ERROR.PIPE_NOT_CONNECTED) return 'closed';
        if (err !== ERROR_IO_PENDING) throw new Win32CallError('ReadFile', err);
      }
      this.readOv.pending = true;
    }
    const r = this.readOv.result(this.h, false);
    if (r === null) return null;
    if ('error' in r) { if (r.error === PIPE_ERROR.BROKEN_PIPE || r.error === ERROR_OPERATION_ABORTED) return 'closed'; throw new Win32CallError('ReadFile', r.error); }
    return r.n === 0 ? null : new Uint8Array(Buffer.from(this.readBuf.view.subarray(0, r.n)));
  }

  startWrite(bytes: Uint8Array): void {
    const { k } = lib();
    const size = Math.min(bytes.length, 1024 * 1024);
    if (!this.writeBuf || this.writeBuf.size < size) { this.writeBuf?.free(); this.writeBuf = new Native(Math.max(size, IO_BUFFER)); }
    this.writeBuf.view.set(bytes.subarray(0, size), 0);
    this.writeOv.reset();
    if (!k.WriteFile(this.h, this.writeBuf.at, size, null, this.writeOv.mem.at)) {
      const err = lastError();
      if (err !== ERROR_IO_PENDING) { this.writeOv.pending = false; if (err === PIPE_ERROR.BROKEN_PIPE || err === PIPE_ERROR.NO_DATA) { this.closed = true; return; } throw new Win32CallError('WriteFile', err); }
    }
    this.writeOv.pending = true;
  }

  pollWrite(): number | null | 'closed' {
    if (this.closed) return 'closed';
    const r = this.writeOv.result(this.h, false);
    if (r === null) return null;
    if ('error' in r) return 'closed';
    return r.n;
  }

  close(): void {
    const { k } = lib();
    for (const ov of [this.connectOv, this.readOv, this.writeOv]) ov.cancel(this.h);
    k.DisconnectNamedPipe(this.h);
    k.CloseHandle(this.h);
    for (const ov of [this.connectOv, this.readOv, this.writeOv]) ov.free();
    this.readBuf.free();
    this.writeBuf?.free();
  }
}

/** The daemon's side of the pipe. */
export function loadPipeServerApi(): PipeServerApi {
  return {
    create(name, sddl, first) {
      const { k } = lib();
      const openMode = (PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0)) >>> 0;
      const pipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
      const h = withSecurityAttributes(sddl, (sa) => big(k.CreateNamedPipeW(wide(name), openMode, pipeMode, PIPE_UNLIMITED_INSTANCES, IO_BUFFER, IO_BUFFER, 0, sa)));
      if (h === INVALID_HANDLE_VALUE) fail('CreateNamedPipeW');
      return new ServerEnd(h);
    },
  };
}

class ClientEnd implements PipeClientEnd {
  private readonly ov = new Overlapped();
  private readonly buf = new Native(IO_BUFFER);
  constructor(private readonly h: bigint) {}
  serverPid(): number {
    const out = new Uint32Array(1);
    if (!lib().k.GetNamedPipeServerProcessId(this.h, out)) fail('GetNamedPipeServerProcessId');
    return out[0]!;
  }
  /** One overlapped operation, waited for at most `ms`. */
  private run(op: 'ReadFile' | 'WriteFile', size: number, ms: number): { n: number } | { error: number } | 'timeout' {
    const { k } = lib();
    this.ov.reset();
    const started = op === 'ReadFile' ? k.ReadFile(this.h, this.buf.at, size, null, this.ov.mem.at) : k.WriteFile(this.h, this.buf.at, size, null, this.ov.mem.at);
    if (!started) { const err = lastError(); if (err !== ERROR_IO_PENDING) return { error: err }; }
    this.ov.pending = true;
    const waited = k.WaitForSingleObject(this.ov.event, Math.max(0, Math.min(0xfffffffe, Math.floor(ms))));
    if (waited === WAIT_TIMEOUT) { this.ov.cancel(this.h); return 'timeout'; }
    if (waited !== WAIT_OBJECT_0) { this.ov.cancel(this.h); return { error: lastError() }; }
    return this.ov.result(this.h, true) ?? 'timeout';
  }
  write(bytes: Uint8Array, timeoutMs: number): void {
    const until = Date.now() + timeoutMs;
    let at = 0;
    while (at < bytes.length) {
      const size = Math.min(IO_BUFFER, bytes.length - at);
      this.buf.view.set(bytes.subarray(at, at + size), 0);
      const r = this.run('WriteFile', size, until - Date.now());
      if (r === 'timeout') throw new Win32CallError('WriteFile', WAIT_TIMEOUT);
      if ('error' in r) throw new Win32CallError('WriteFile', r.error);
      if (r.n === 0) throw new Win32CallError('WriteFile', 0);
      at += r.n;
    }
  }
  read(timeoutMs: number): Uint8Array | 'closed' | 'timeout' {
    const r = this.run('ReadFile', IO_BUFFER, timeoutMs);
    if (r === 'timeout') return 'timeout';
    if ('error' in r) { if (r.error === PIPE_ERROR.BROKEN_PIPE) return 'closed'; throw new Win32CallError('ReadFile', r.error); }
    return r.n === 0 ? 'closed' : new Uint8Array(Buffer.from(this.buf.view.subarray(0, r.n)));
  }
  close(): void { lib().k.CloseHandle(this.h); this.ov.free(); this.buf.free(); }
}

/** The helpers' side of the pipe. */
export function loadPipeClientApi(): PipeClientApi {
  return {
    open(name, timeoutMs) {
      const { k } = lib();
      const until = Date.now() + timeoutMs;
      for (;;) {
        const { result: h, code: err } = withLastError(() => big(k.CreateFileW(wide(name), (GENERIC_READ | GENERIC_WRITE) >>> 0, 0, null, OPEN_EXISTING, (FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION) >>> 0, 0n)), (v) => v !== INVALID_HANDLE_VALUE, lastError);
        if (h !== INVALID_HANDLE_VALUE) return new ClientEnd(h);
        if (err === PIPE_ERROR.FILE_NOT_FOUND) return null;
        if (err !== PIPE_ERROR.PIPE_BUSY) throw new Win32CallError('CreateFileW(pipe)', err);
        const left = until - Date.now();
        if (left <= 0) throw new Win32CallError('WaitNamedPipeW', err);
        k.WaitNamedPipeW(wide(name), Math.max(1, Math.min(1000, left)));
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------

function withProcess<T>(pid: number, fn: (h: bigint) => T): T | null {
  const { k } = lib();
  const h = big(k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
  if (h === 0n) return null;
  try { return fn(h); } finally { k.CloseHandle(h); }
}

function tokenSid(process: bigint): string | null {
  const { a, k } = lib();
  const token = new BigUint64Array(1);
  if (!a.OpenProcessToken(process, TOKEN_QUERY, token)) return null;
  try {
    const buf = new Native(512);
    try {
      const ret = new Uint32Array(1);
      if (!a.GetTokenInformation(token[0]!, TOKEN_USER_CLASS, buf.at, 512, ret)) return null;
      const str = new BigUint64Array(1);
      if (!a.ConvertSidToStringSidW(buf.view.readBigUInt64LE(0), str)) return null;
      try { return readWide(str[0]!); } finally { k.LocalFree(str[0]!); }
    } finally { buf.free(); }
  } finally { k.CloseHandle(token[0]!); }
}

/** This process's account as `LookupAccountSidW` names it: the name and its domain (the computer's name for a local account). */
function thisAccount(): { name: string; domain: string } | null {
  const { a, k } = lib();
  const token = new BigUint64Array(1);
  if (!a.OpenProcessToken(big(k.GetCurrentProcess()), TOKEN_QUERY, token)) return null;
  const buf = new Native(512);
  try {
    const ret = new Uint32Array(1);
    if (!a.GetTokenInformation(token[0]!, TOKEN_USER_CLASS, buf.at, 512, ret)) return null;
    const name = Buffer.alloc(512);
    const domain = Buffer.alloc(512);
    const nameLen = new Uint32Array([256]);
    const domainLen = new Uint32Array([256]);
    const use = new Uint32Array(1);
    if (!a.LookupAccountSidW(null, buf.view.readBigUInt64LE(0), name, nameLen, domain, domainLen, use)) return null;
    return { name: name.subarray(0, nameLen[0]! * 2).toString('utf16le'), domain: domain.subarray(0, domainLen[0]! * 2).toString('utf16le') };
  } finally { buf.free(); k.CloseHandle(token[0]!); }
}

/** Who a process is: its image and its token's user SID. */
export function loadProcessIdentity(): PipeServerIdentity {
  return {
    imagePath(pid) {
      return withProcess(pid, (h) => {
        const buf = Buffer.alloc(32_768 * 2);
        const size = new Uint32Array([32_768]);
        if (!lib().k.QueryFullProcessImageNameW(h, 0, buf, size)) return null;
        return buf.subarray(0, size[0]! * 2).toString('utf16le');
      });
    },
    userSid: (pid) => withProcess(pid, (h) => tokenSid(h)),
  };
}

/** The process table and command lines. `systemDir` is `FOLDERID_System` (Windows PowerShell for WMI). */
export function loadWindowsProcessApi(systemDir: string | null): WindowsProcessApi {
  return {
    snapshot(): SnapshotEntry[] {
      const { k } = lib();
      const snap = big(k.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
      if (snap === INVALID_HANDLE_VALUE) fail('CreateToolhelp32Snapshot');
      try {
        const out: SnapshotEntry[] = [];
        const entry = Buffer.alloc(PROCESSENTRY32W_SIZE);
        entry.writeUInt32LE(PROCESSENTRY32W_SIZE, 0);
        let ok = k.Process32FirstW(snap, entry);
        while (ok && out.length < 65_536) {
          const name = entry.subarray(44, 44 + 520);
          const end = (() => { for (let i = 0; i < 520; i += 2) if (name[i] === 0 && name[i + 1] === 0) return i; return 520; })();
          out.push({ pid: entry.readUInt32LE(8), parent: entry.readUInt32LE(32), exe: name.subarray(0, end).toString('utf16le') });
          entry.writeUInt32LE(PROCESSENTRY32W_SIZE, 0);
          ok = k.Process32NextW(snap, entry);
        }
        return out;
      } finally { k.CloseHandle(snap); }
    },
    createdAt(pid) {
      return withProcess(pid, (h) => {
        const t = Buffer.alloc(32);
        if (!lib().k.GetProcessTimes(h, t.subarray(0, 8), t.subarray(8, 16), t.subarray(16, 24), t.subarray(24, 32))) return null;
        return t.readBigUInt64LE(0);
      });
    },
    commandLines(pids) {
      const out = new Map<number, string>();
      const ids = pids.filter((p) => Number.isSafeInteger(p) && p > 0).slice(0, 32);
      if (!ids.length || !systemDir) return out;
      const ps = W.join(systemDir, ...POWERSHELL_UNDER_SYSTEM);
      const filter = ids.map((p) => `ProcessId=${p}`).join(' OR ');
      const script = `Get-CimInstance -ClassName Win32_Process -Filter '${filter}' | Select-Object ProcessId, CommandLine | ConvertTo-Json -Compress`;
      const root = W.dirname(systemDir);
      const r = spawnSync(ps, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], { encoding: 'utf8', timeout: 15_000, windowsHide: true, env: { SystemRoot: root, windir: root }, stdio: ['ignore', 'pipe', 'pipe'] });
      if (r.status !== 0 || !r.stdout.trim()) return out;
      let rows: unknown;
      try { rows = JSON.parse(r.stdout); } catch { return out; }
      for (const row of Array.isArray(rows) ? rows : [rows]) {
        if (row && typeof row === 'object' && typeof (row as { ProcessId?: unknown }).ProcessId === 'number' && typeof (row as { CommandLine?: unknown }).CommandLine === 'string') {
          out.set((row as { ProcessId: number }).ProcessId, (row as { CommandLine: string }).CommandLine);
        }
      }
      return out;
    },
  };
}

// ---------------------------------------------------------------------------
// The service control manager
// ---------------------------------------------------------------------------

function withScm<T>(access: number, fn: (scm: bigint) => T): T {
  const { a } = lib();
  const scm = big(a.OpenSCManagerW(null, null, access));
  if (scm === 0n) fail('OpenSCManagerW');
  try { return fn(scm); } finally { a.CloseServiceHandle(scm); }
}

function withService<T>(name: string, access: number, fn: (svc: bigint) => T): T {
  return withScm(SC_MANAGER_CONNECT, (scm) => {
    const { a } = lib();
    const { result: svc, code } = withLastError(() => big(a.OpenServiceW(scm, wide(name), access)), (v) => v !== 0n, lastError);
    if (svc === 0n) throw new Win32CallError('OpenServiceW', code);
    try { return fn(svc); } finally { a.CloseServiceHandle(svc); }
  });
}

/** A query into native memory sized by a first call (`ERROR_INSUFFICIENT_BUFFER`). */
function queryBuffer(call: (at: Pointer | null, size: number, needed: Uint32Array) => number, op: string): Native {
  const needed = new Uint32Array(1);
  if (call(null, 0, needed) === 0 && needed[0] === 0) fail(op);
  const mem = new Native(Math.max(needed[0]!, 64));
  if (!call(mem.at, mem.size, needed)) { mem.free(); fail(op); }
  return mem;
}

function readConfig(svc: bigint): ServiceConfig & { startName: string | null } {
  const { a } = lib();
  const mem = queryBuffer((at, size, needed) => a.QueryServiceConfigW(svc, at, size, needed), 'QueryServiceConfigW');
  try {
    // QUERY_SERVICE_CONFIGW: dwServiceType 0, dwStartType 4, dwErrorControl 8, lpBinaryPathName 16,
    // lpLoadOrderGroup 24, dwTagId 32, lpDependencies 40, lpServiceStartName 48, lpDisplayName 56.
    const v = mem.view;
    const start = v.readBigUInt64LE(48);
    return { type: v.readUInt32LE(0), start: v.readUInt32LE(4), errorControl: v.readUInt32LE(8), binaryPath: readWide(v.readBigUInt64LE(16)), display: readWide(v.readBigUInt64LE(56)), startName: start ? readWide(start) : null };
  } finally { mem.free(); }
}

const isMissing = (e: unknown) => e instanceof Win32CallError && e.code === ERROR_SERVICE_DOES_NOT_EXIST;

function enumerate(prefix: string): Array<{ name: string; running: boolean }> {
  return withScm(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE, (scm) => {
    const { a } = lib();
    const out: Array<{ name: string; running: boolean }> = [];
    const resume = new Uint32Array(1);
    const mem = new Native(256 * 1024);
    try {
      for (let round = 0; round < 64; round += 1) {
        const needed = new Uint32Array(1);
        const count = new Uint32Array(1);
        const ok = a.EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, ENUM_TYPES, SERVICE_STATE_ALL, mem.at, mem.size, needed, count, resume, null);
        const err = ok ? 0 : lastError();
        if (!ok && err !== ERROR_MORE_DATA) throw new Win32CallError('EnumServicesStatusExW', err);
        // ENUM_SERVICE_STATUS_PROCESSW: lpServiceName 0, lpDisplayName 8, SERVICE_STATUS_PROCESS at 16 (dwCurrentState at 20); 56 bytes.
        for (let i = 0; i < count[0]!; i += 1) {
          const name = readWide(mem.view.readBigUInt64LE(i * 56));
          if (name.toLowerCase().startsWith(prefix.toLowerCase())) out.push({ name, running: mem.view.readUInt32LE(i * 56 + 20) === SERVICE_RUNNING });
        }
        if (ok) break;
      }
    } finally { mem.free(); }
    return out;
  });
}

function failureStruct(actions: FailureActions): { struct: Native; list: Native } {
  // SERVICE_FAILURE_ACTIONSW: dwResetPeriod 0, lpRebootMsg 8, lpCommand 16, cActions 24, lpsaActions 32 (40 bytes);
  // SC_ACTION: Type, Delay (8 bytes each).
  const list = new Native(Math.max(8, actions.actions.length * 8));
  actions.actions.forEach((x, i) => { list.view.writeUInt32LE(x.type, i * 8); list.view.writeUInt32LE(x.delayMs, i * 8 + 4); });
  const struct = new Native(40);
  struct.view.writeUInt32LE(actions.resetPeriodSeconds, 0);
  struct.view.writeUInt32LE(actions.actions.length, 24);
  struct.view.writeBigUInt64LE(BigInt(list.at), 32);
  return { struct, list };
}

/** The service control manager for the managed installer and `doctor`. */
export function loadScmApi(): ScmApi & ScmClientApi {
  const { a, k } = lib();
  const config = (name: string): ServiceConfig | null => {
    try { return withService(name, SERVICE_QUERY_CONFIG, (svc) => { const { startName: _s, ...c } = readConfig(svc); return c; }); } catch (e) { if (isMissing(e)) return null; throw e; }
  };
  return {
    isElevated() {
      const token = new BigUint64Array(1);
      if (!a.OpenProcessToken(big(k.GetCurrentProcess()), TOKEN_QUERY, token)) fail('OpenProcessToken');
      try {
        const elevation = new Uint32Array(1);
        const ret = new Uint32Array(1);
        if (!a.GetTokenInformation(token[0]!, TOKEN_ELEVATION_CLASS, elevation, 4, ret)) fail('GetTokenInformation(TokenElevation)');
        return elevation[0] !== 0;
      } finally { k.CloseHandle(token[0]!); }
    },
    create(name, c) {
      withScm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE, (scm) => {
        const { result: svc, code } = withLastError(() => big(a.CreateServiceW(scm, wide(name), wide(c.display), SERVICE_ALL_ACCESS, c.type, c.start, c.errorControl, wide(c.binaryPath), null, null, null, null, null)), (v) => v !== 0n, lastError);
        if (svc === 0n) throw new Win32CallError('CreateServiceW', code);
        a.CloseServiceHandle(svc);
      });
    },
    change(name, c) {
      withService(name, SERVICE_CHANGE_CONFIG, (svc) => {
        if (!a.ChangeServiceConfigW(svc, c.type, c.start, c.errorControl, wide(c.binaryPath), null, null, null, null, null, wide(c.display))) fail('ChangeServiceConfigW');
      });
    },
    setFailureActions(name, actions) {
      // SC_ACTION_RESTART needs SERVICE_START on the handle (ChangeServiceConfig2W).
      withService(name, SERVICE_CHANGE_CONFIG | SERVICE_START, (svc) => {
        const { struct, list } = failureStruct(actions);
        try { if (!a.ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, struct.at)) fail('ChangeServiceConfig2W(FAILURE_ACTIONS)'); } finally { struct.free(); list.free(); }
      });
    },
    setFailureActionsOnNonCrash(name, on) {
      withService(name, SERVICE_CHANGE_CONFIG, (svc) => {
        const flag = new Int32Array([on ? 1 : 0]);
        if (!a.ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, flag)) fail('ChangeServiceConfig2W(FAILURE_ACTIONS_FLAG)');
      });
    },
    config,
    failure(name) {
      try {
        return withService(name, SERVICE_QUERY_CONFIG, (svc) => {
          const mem = queryBuffer((at, size, needed) => a.QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, at, size, needed), 'QueryServiceConfig2W');
          let actions: FailureActions;
          try {
            const count = mem.view.readUInt32LE(24);
            const list = mem.view.readBigUInt64LE(32);
            const items: Array<{ type: number; delayMs: number }> = [];
            if (list && count) {
              const view = Buffer.from(toArrayBuffer(Number(list) as Pointer, 0, count * 8));
              for (let i = 0; i < count; i += 1) items.push({ type: view.readUInt32LE(i * 8), delayMs: view.readUInt32LE(i * 8 + 4) });
            }
            actions = { resetPeriodSeconds: mem.view.readUInt32LE(0), actions: items };
          } finally { mem.free(); }
          const flag = new Int32Array(1);
          const needed = new Uint32Array(1);
          if (!a.QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, flag, 4, needed)) fail('QueryServiceConfig2W(FLAG)');
          return { actions, onNonCrash: flag[0] !== 0 };
        });
      } catch (e) { if (isMissing(e)) return null; throw e; }
    },
    list: enumerate,
    stop(name) {
      withService(name, SERVICE_STOP | SERVICE_QUERY_STATUS, (svc) => {
        const st = Buffer.alloc(28);
        if (!a.ControlService(svc, SERVICE_CONTROL_STOP, st)) { const err = lastError(); if (err !== ERROR_SERVICE_NOT_ACTIVE) throw new Win32CallError('ControlService', err); }
      });
    },
    remove(name) {
      withService(name, DELETE, (svc) => { if (!a.DeleteService(svc)) fail('DeleteService'); });
    },
    templateExists() {
      try { return withService('governagentsd', SERVICE_QUERY_STATUS, () => true); } catch (e) { if (isMissing(e)) return false; throw e; }
    },
    instances() {
      return enumerate('governagentsd_').map((s) => {
        let startName: string | null = null;
        try { startName = withService(s.name, SERVICE_QUERY_CONFIG, (svc) => readConfig(svc).startName); } catch { startName = null; }
        return { name: s.name, startName, running: s.running };
      });
    },
    start(name) {
      withService(name, SERVICE_START, (svc) => { if (!a.StartServiceW(svc, 0, null)) fail('StartServiceW'); });
    },
  };
}

// ---------------------------------------------------------------------------
// The service dispatcher
// ---------------------------------------------------------------------------

/** Kept for the process's life: the callbacks and the memory the dispatcher thread reads. */
const keep: unknown[] = [];

/** `StartServiceCtrlDispatcherW` on a native thread, the service main and the control handler as thread-safe callbacks. */
export function loadServiceDispatcher(): ServiceDispatcher {
  const { a, k } = lib();
  let statusHandle = 0n;
  return {
    connect(name, handlers) {
      const nameMem = new Native((name.length + 1) * 2);
      nameMem.view.write(`${name}\0`, 'utf16le');
      const handler = new JSCallback((control: number) => { handlers.onControl(control); return 0; }, { args: [u32, u32, ptr, ptr], returns: u32, threadsafe: true });
      const main = new JSCallback(() => {
        statusHandle = big(a.RegisterServiceCtrlHandlerExW(nameMem.at, handler.ptr, null));
        handlers.onStart();
      }, { args: [u32, ptr], returns: VOID, threadsafe: true });
      // SERVICE_TABLE_ENTRYW[2]: { lpServiceName, lpServiceProc }, then { NULL, NULL } (32 bytes).
      const table = new Native(32);
      table.view.writeBigUInt64LE(BigInt(nameMem.at), 0);
      table.view.writeBigUInt64LE(BigInt(main.ptr ?? 0), 8);
      keep.push(nameMem, handler, main, table);
      const advapi = big(k.GetModuleHandleW(wide('advapi32.dll')));
      const dispatcher = big(k.GetProcAddress(advapi, Buffer.from('StartServiceCtrlDispatcherW\0', 'latin1')));
      if (advapi === 0n || dispatcher === 0n) return { ok: false, code: lastError() };
      const thread = big(k.CreateThread(null, 0n, dispatcher, BigInt(table.at), 0, null));
      if (thread === 0n) return { ok: false, code: lastError() };
      keep.push(thread);
      // Not started by the service control manager: the dispatcher returns at once with FALSE
      // (ERROR_FAILED_SERVICE_CONTROLLER_CONNECT); started by it, the dispatcher thread keeps running.
      if (k.WaitForSingleObject(thread, 500) === WAIT_OBJECT_0) {
        const code = new Uint32Array(1);
        k.GetExitCodeThread(thread, code);
        return code[0] ? { ok: true } : { ok: false, code: 1063 };
      }
      return { ok: true };
    },
    setStatus(s: ServiceStatus) {
      if (statusHandle === 0n) throw new Win32CallError('SetServiceStatus', 6);
      // SERVICE_STATUS: dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode, dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint.
      const st = Buffer.alloc(28);
      [SERVICE_WIN32_OWN_PROCESS, s.state, s.controlsAccepted, s.win32ExitCode, s.serviceExitCode, s.checkPoint, s.waitHint].forEach((v, i) => st.writeUInt32LE(v >>> 0, i * 4));
      if (!a.SetServiceStatus(statusHandle, st)) fail('SetServiceStatus');
    },
  };
}

// ---------------------------------------------------------------------------
// The host
// ---------------------------------------------------------------------------

/** This account's daemon host on this Windows machine (`windowsDaemonRequest`'s), from the platform. */
export function windowsDaemonHost(win: WindowsPlatform): WindowsDaemonHost {
  const sid = win.userSid();
  let managed = false;
  try { managed = win.isAdminOnly(win.machineConfigPath()).ok; } catch { managed = false; }
  let systemDir: string | null = null;
  try { systemDir = win.systemDir(); } catch { systemDir = null; }
  const image = managed ? managedInstallImage(win.programFilesDir()) : userInstallImage(win.localAppDataDir());
  const scm = loadScmApi();
  // Read only when a managed install asks the service control manager (a domain account's lookup can reach a domain
  // controller, which the hook's budget should not wait for on every call).
  let names: string[] | null = null;
  return {
    sid,
    get accountNames() {
      if (names) return names;
      const named = thisAccount();
      const account = named ? null : win.currentAccount();
      names = accountNamesOf({ sid, name: named?.name ?? (account?.ok ? account.account.name : sid), domain: named?.domain ?? null });
      return names;
    },
    managed,
    image,
    pipe: loadPipeClientApi(),
    ids: loadProcessIdentity(),
    scm,
    isFile: (p) => { const id = win.fileIdentity(p); return id !== null; },
    spawnDetached(file, args, env) {
      const child = spawn(file, [...args], { detached: true, stdio: 'ignore', windowsHide: true, env, cwd: W.dirname(file) });
      child.unref();
    },
    systemDir,
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    now: () => Date.now(),
    // One start at a time across processes: a timestamp under the private state folder, written under its lock.
    mayStart: () => {
      const stateDir = win.stateDir();
      const files = win.privateFiles(stateDir);
      const file = files.path.join(stateDir, 'run', 'daemon-start');
      return files.withLock(file, startThrottle(() => files.readText(file, { maxBytes: 64 }), (t) => files.atomicReplace(file, t), () => Date.now()), 200) ?? false;
    },
  };
}
