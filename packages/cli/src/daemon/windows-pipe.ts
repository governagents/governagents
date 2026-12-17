/**
 * `governagentsd`'s transport on Windows ("Transport" and "The pipe client"):
 * a named pipe in place of 7.2.2's unix socket, with the same line protocol (`./protocol.ts`: the daemon greets with
 * `{"version"}`, the peer sends one request line, the daemon answers one reply line).
 *
 *   - **The pipe** is `\\.\pipe\governagents-<current user SID>` (`daemonPipeName`). The daemon creates it
 *     (`CreateNamedPipeW`) with a protected DACL that grants access only to that SID (`daemonPipeSddl`),
 *     `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance and `PIPE_REJECT_REMOTE_CLIENTS`. The pipe namespace is
 *     machine-wide, so another local user can create the name first: the daemon's own create then fails
 *     (`ERROR_ACCESS_DENIED`, the CreateNamedPipeW reference), and it refuses to start and says why. A squatter is
 *     detected, not prevented.
 *   - **The pipe client** (`windowsPipeExchange`) opens the pipe with `SECURITY_SQOS_PRESENT |
 *     SECURITY_IDENTIFICATION` (a server can identify the client, never impersonate it), asks
 *     `GetNamedPipeServerProcessId` for the server, and refuses the server unless its process runs as the current
 *     user's SID and its image is `swayantra.exe`, or a `swayantra.exe.old-*` file `update` renamed aside, directly in
 *     one of the install folders it is given (`<LOCALAPPDATA>\Programs\SwaYantra\` on a user install,
 *     `<ProgramFiles>\GovernAgents\` on a managed install; other OS users cannot write either). Only then does it send
 *     the request. This owner and image check is what rejects a squatting server.
 *
 * These checks give what the unix socket's file permissions give: no other OS user can connect to the daemon or pose
 * as it. They are not a control against the agent, which runs as the same user.
 *
 * Pure: the pipe calls are injected (`PipeServerApi`, `PipeClientApi`, `PipeServerIdentity`); `./windows-ffi.ts`
 * implements them with `bun:ffi` on a Windows host and the tests use fakes (`test/helpers/fake-daemon-windows.ts`).
 * Part of the hook's graph (the hook's `record-session` uses the client): Node built-ins and pure modules only.
 */
import * as nodePath from 'node:path';
import { sameWindowsPath } from '../platform/windows-paths';
import { DaemonError, MAX_DAEMON_BYTES, parseDaemonRequest, type DaemonReply, type DaemonRequest } from './protocol';

const W = nodePath.win32;
const SID_RE = /^S-1-\d+(?:-\d+){1,14}$/;

/** `\\.\pipe\governagents-`: the daemon's pipe is this followed by the account's SID. */
export const DAEMON_PIPE_PREFIX = '\\\\.\\pipe\\governagents-';
/** The daemon image's name in an install folder: `governagents.exe`, or `swayantra.exe` (an install from before the rename, the managed install). */
export const DAEMON_IMAGE = 'governagents.exe';
export const DAEMON_IMAGES: readonly string[] = Object.freeze([DAEMON_IMAGE, 'swayantra.exe']);
/** `<image>.old-<label>`: an image `update` renamed aside (the `OLD_BINARY_RE`; a test keeps them equal). */
export const DAEMON_OLD_IMAGE_RE = /^(?:governagents|swayantra)\.exe\.old-[0-9A-Za-z][0-9A-Za-z.-]{0,79}$/i;
/** Win32 error codes the pipe code reads (the system error codes reference). */
export const PIPE_ERROR = Object.freeze({ FILE_NOT_FOUND: 2, ACCESS_DENIED: 5, BROKEN_PIPE: 109, PIPE_BUSY: 231, NO_DATA: 232, PIPE_NOT_CONNECTED: 233, PIPE_CONNECTED: 535 });

/** The daemon's pipe for an account: `\\.\pipe\governagents-<SID>`. Throws on a value that is not a SID. */
export function daemonPipeName(sid: string): string {
  if (!SID_RE.test(sid)) throw new DaemonError('invalid-sid', 'the account SID is not a SID; governagentsd has no pipe name');
  return `${DAEMON_PIPE_PREFIX}${sid}`;
}

/** The pipe's security descriptor: a protected DACL with one entry, full access for the account's SID. */
export function daemonPipeSddl(sid: string): string {
  if (!SID_RE.test(sid)) throw new DaemonError('invalid-sid', 'the account SID is not a SID');
  return `D:P(A;;GA;;;${sid})`;
}

// ---------------------------------------------------------------------------
// The server
// ---------------------------------------------------------------------------

/** One server end of the pipe (one `CreateNamedPipeW` instance), driven without blocking (overlapped I/O). */
export interface PipeServerEnd {
  /** Starts `ConnectNamedPipe` once, then reports whether a client is connected (`ERROR_PIPE_CONNECTED` counts). */
  pollConnect(): 'pending' | 'connected';
  /** `GetNamedPipeClientProcessId`. */
  clientPid(): number;
  /** Starts a read when none is pending; the bytes once one completes, null while it is pending, `closed` at the end. */
  pollRead(): Uint8Array | null | 'closed';
  /** Starts writing `bytes` (copied); only one write is in flight at a time. */
  startWrite(bytes: Uint8Array): void;
  /** How many bytes the write in flight wrote once it completes, null while it is pending, `closed` when the client is gone. */
  pollWrite(): number | null | 'closed';
  /** Cancels what is pending, `DisconnectNamedPipe`, `CloseHandle`. */
  close(): void;
}

export interface PipeServerApi {
  /**
   * `CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
   * PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES, …,
   * SECURITY_ATTRIBUTES(sddl))`. Throws a `Win32Error`-like `{ code }` on failure.
   */
  create(name: string, sddl: string, first: boolean): PipeServerEnd;
}

interface Client { end: PipeServerEnd; pid: number; input: Buffer; output: Buffer; writing: boolean; requested: boolean; done: boolean; deadline: number; draining?: boolean }

const codeOf = (e: unknown): number | null => (e && typeof e === 'object' && 'code' in e && typeof (e as { code: unknown }).code === 'number' ? (e as { code: number }).code : null);

export interface WindowsPipeServer {
  stop(): void;
  /** One pass of the loop (the timer calls it; tests may too). */
  tick(): void;
  /** The connected clients. */
  clients(): number;
}

/**
 * The daemon's pipe: the same loop as 7.2.2's socket server (`./server.ts`), over pipe instances. One instance
 * waits for a client; when one connects it is served and a new instance is created to wait. At most 64 clients, each
 * closed after 45 s. `handle` gets the client's process id (`GetNamedPipeClientProcessId`). Throws `pipe-name-taken`
 * when the first instance cannot be created because the name exists: another daemon runs, or a process squats it.
 */
export function startWindowsPipeServer(opts: {
  name: string;
  sddl: string;
  version: string;
  api: PipeServerApi;
  handle: (request: DaemonRequest, peerPid: number) => Promise<DaemonReply>;
  onError: (code: string) => void;
  /** Hygiene beyond the DACL: which client process ids are served (the account's own processes). */
  allowPeer?: (pid: number) => boolean;
  /** Polling interval; 0 starts no timer (the caller drives `tick`). */
  intervalMs?: number;
  now?: () => number;
}): WindowsPipeServer {
  const now = opts.now ?? Date.now;
  let listening: PipeServerEnd | null;
  try {
    listening = opts.api.create(opts.name, opts.sddl, true);
  } catch (e) {
    if (codeOf(e) === PIPE_ERROR.ACCESS_DENIED) {
      throw new DaemonError('pipe-name-taken', `${opts.name} already exists: another process holds that pipe name (a second governagentsd, or a process of another account squatting it), so this governagentsd does not start; run governagents doctor`);
    }
    throw new DaemonError('pipe-create-failed', `${opts.name} could not be created (Win32 error ${codeOf(e) ?? 'unknown'})`);
  }
  const clients = new Set<Client>();
  let stopped = false;
  const close = (c: Client) => { clients.delete(c); try { c.end.close(); } catch { /* already gone */ } };
  const tick = (): void => {
    if (stopped) return;
    try {
      // The next client waits on a new instance (not the first: the name is ours now).
      listening ??= opts.api.create(opts.name, opts.sddl, false);
      if (listening.pollConnect() === 'connected') {
        const end = listening;
        listening = null;
        // The next instance waits at once, so a client that comes next finds one (a failure is retried next pass).
        try { listening = opts.api.create(opts.name, opts.sddl, false); } catch { listening = null; }
        let pid = 0;
        try { pid = end.clientPid(); } catch { pid = 0; }
        if (pid <= 0 || clients.size >= 64 || (opts.allowPeer && !opts.allowPeer(pid))) { try { end.close(); } catch { /* gone */ } }
        else clients.add({ end, pid, input: Buffer.alloc(0), output: Buffer.from(`${JSON.stringify({ version: opts.version })}\n`), writing: false, requested: false, done: false, deadline: now() + 45_000 });
      }
    } catch (e) { opts.onError(e instanceof DaemonError ? e.code : 'pipe-accept-failed'); }
    for (const c of [...clients]) {
      try {
        if (c.deadline <= now()) { close(c); continue; }
        if (c.output.length) {
          if (!c.writing) { c.end.startWrite(c.output); c.writing = true; }
          const written = c.end.pollWrite();
          if (written === 'closed') { close(c); continue; }
          if (written === null) continue;
          c.writing = false;
          c.output = c.output.subarray(written);
          // Disconnecting discards what the client has not read yet (DisconnectNamedPipe), so after the reply the
          // instance waits for the client to close its end (or for the deadline), never blocking on FlushFileBuffers.
          if (!c.output.length && c.done) c.draining = true;
          continue;
        }
        if (c.draining) { const r = c.end.pollRead(); if (r === 'closed') close(c); continue; }
        if (c.requested) continue;
        const chunk = c.end.pollRead();
        if (chunk === null) continue;
        if (chunk === 'closed') { close(c); continue; }
        c.input = Buffer.concat([c.input, chunk]);
        if (c.input.length > MAX_DAEMON_BYTES) { close(c); continue; }
        if (!c.input.includes(10)) continue;
        c.requested = true;
        void (async (): Promise<DaemonReply> => {
          try {
            let value: unknown;
            try { value = JSON.parse(c.input.toString('utf8').trim()); } catch { throw new DaemonError('invalid-request'); }
            return await opts.handle(parseDaemonRequest(value), c.pid);
          } catch (e) {
            if (e instanceof DaemonError) return { ok: false, code: e.code, message: e.message };
            opts.onError('request-failed');
            return { ok: false, code: 'daemon-error', message: 'daemon request failed; credential withheld' };
          }
        })().then((reply) => {
          if (stopped || !clients.has(c)) return;
          c.output = Buffer.from(`${JSON.stringify(reply)}\n`);
          if (c.output.length > MAX_DAEMON_BYTES) c.output = Buffer.from('{"ok":false,"code":"reply-too-large","message":"credential withheld"}\n');
          c.done = true;
        });
      } catch (e) { opts.onError(e instanceof DaemonError ? e.code : 'pipe-error'); close(c); }
    }
  };
  const interval = opts.intervalMs ?? 5;
  const timer = interval > 0 ? setInterval(tick, interval) : null;
  return {
    tick,
    clients: () => clients.size,
    stop() {
      if (stopped) return;
      stopped = true;
      if (timer) clearInterval(timer);
      try { listening?.close(); } catch { /* gone */ }
      for (const c of [...clients]) close(c);
    },
  };
}

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

/** The client end of the pipe. Each call waits at most `timeoutMs` (overlapped I/O with a wait, cancelled on timeout). */
export interface PipeClientEnd {
  /** `GetNamedPipeServerProcessId`. */
  serverPid(): number;
  /** Writes every byte; throws on a timeout or a broken pipe. */
  write(bytes: Uint8Array, timeoutMs: number): void;
  /** Some bytes, `closed` at the end of the stream, or `timeout` (the FFI layer waits synchronously; a fake may resolve later). */
  read(timeoutMs: number): Uint8Array | 'closed' | 'timeout' | Promise<Uint8Array | 'closed' | 'timeout'>;
  close(): void;
}

export interface PipeClientApi {
  /**
   * `CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
   * SECURITY_IDENTIFICATION)`, retrying `ERROR_PIPE_BUSY` with `WaitNamedPipeW` within `timeoutMs`. Null when no pipe
   * of that name exists (`ERROR_FILE_NOT_FOUND`); throws a `{ code }` error otherwise.
   */
  open(name: string, timeoutMs: number): PipeClientEnd | null;
}

/** Who a pipe server is: the process's image (`QueryFullProcessImageNameW`) and its token's user SID. Null when unreadable. */
export interface PipeServerIdentity {
  imagePath(pid: number): string | null;
  userSid(pid: number): string | null;
}

/** Whether `image` is the daemon's image, or one `update` renamed aside, directly in one of `installDirs`. */
export function isDaemonImage(image: string, installDirs: readonly string[]): boolean {
  if (!W.isAbsolute(image) || /[\0]/.test(image)) return false;
  const base = W.basename(image);
  if (!DAEMON_IMAGES.includes(base.toLowerCase()) && !DAEMON_OLD_IMAGE_RE.test(base)) return false;
  return installDirs.some((dir) => sameWindowsPath(W.dirname(image), dir));
}

/** Why the server process `pid` is not this account's daemon, or null when it is. */
export function pipeServerProblem(pid: number, ids: PipeServerIdentity, expect: { sid: string; installDirs: readonly string[] }): string | null {
  if (!Number.isSafeInteger(pid) || pid <= 0) return 'the pipe server process cannot be identified';
  let sid: string | null;
  let image: string | null;
  try { sid = ids.userSid(pid); } catch { sid = null; }
  if (sid === null) return `the pipe server (process ${pid}) runs as an account this process cannot read, so it is not trusted`;
  if (sid.toUpperCase() !== expect.sid.toUpperCase()) return `the pipe server (process ${pid}) runs as another account (${sid}), not this one: a process squatting the daemon's pipe name`;
  try { image = ids.imagePath(pid); } catch { image = null; }
  if (image === null) return `the pipe server's image (process ${pid}) cannot be read, so it is not trusted`;
  if (!isDaemonImage(image, expect.installDirs)) return `the pipe server runs ${image}, not governagents.exe or swayantra.exe from ${expect.installDirs.join(' or ')}: it is not governagentsd`;
  return null;
}

/** What `windowsPipeExchange` needs: the pipe, how to identify its server, and what the server must be. */
export interface WindowsPipeClientHost {
  api: PipeClientApi;
  ids: PipeServerIdentity;
  /** The account's SID (the pipe's name and the server's expected owner). */
  sid: string;
  /** The folders the daemon's image may be in (one, by install mode). */
  installDirs: readonly string[];
  now?: () => number;
  /** The pipe's name; `daemonPipeName(sid)` unless a test on a real Windows host names one of its own. */
  pipeName?: string;
}

/** No pipe of the daemon's name exists (the daemon is not running). */
export const PIPE_MISSING = 'pipe-missing';

/**
 * One exchange with the daemon over its pipe, as `daemonExchange` (`./client.ts`) does over the socket: the greeting,
 * then (with a request) the request line and the reply line. Throws `DaemonError(PIPE_MISSING)` when the pipe does not
 * exist, `DaemonError('daemon-untrusted')` when its server is not this account's daemon (nothing is sent to it).
 */
export async function windowsPipeExchange(host: WindowsPipeClientHost, request?: DaemonRequest, timeoutMs = 45_000): Promise<DaemonReply | { version: string }> {
  const now = host.now ?? Date.now;
  const until = now() + timeoutMs;
  const left = () => Math.max(0, until - now());
  const name = host.pipeName ?? daemonPipeName(host.sid);
  let end: PipeClientEnd | null;
  try { end = host.api.open(name, left()); } catch (e) {
    throw new DaemonError('daemon-unavailable', `governagentsd's pipe could not be opened (Win32 error ${codeOf(e) ?? 'unknown'}); run governagents doctor`);
  }
  if (end === null) throw new DaemonError(PIPE_MISSING, 'governagentsd is not running (its pipe does not exist)');
  try {
    let pid: number;
    try { pid = end.serverPid(); } catch { pid = 0; }
    const problem = pipeServerProblem(pid, host.ids, { sid: host.sid, installDirs: host.installDirs });
    if (problem) throw new DaemonError('daemon-untrusted', `${problem}; nothing was sent to it (run governagents doctor)`);
    let buffer = Buffer.alloc(0);
    let greeted = false;
    for (;;) {
      while (buffer.includes(10)) {
        const at = buffer.indexOf(10);
        const line = buffer.subarray(0, at).toString('utf8');
        buffer = buffer.subarray(at + 1);
        let value: unknown;
        try { value = JSON.parse(line); } catch { throw new DaemonError('invalid-daemon-reply'); }
        if (!value || typeof value !== 'object') throw new DaemonError('invalid-daemon-reply');
        if (!greeted) {
          if (!('version' in value) || typeof value.version !== 'string') throw new DaemonError('invalid-daemon-reply');
          greeted = true;
          if (!request) return { version: value.version };
          try { end.write(Buffer.from(`${JSON.stringify(request)}\n`), left()); } catch { throw new DaemonError('daemon-closed'); }
        } else {
          if (!('ok' in value) || typeof value.ok !== 'boolean') throw new DaemonError('invalid-daemon-reply');
          return value as DaemonReply;
        }
      }
      if (left() <= 0) throw new DaemonError('daemon-timeout');
      let chunk: Uint8Array | 'closed' | 'timeout';
      try { chunk = await end.read(left()); } catch { throw new DaemonError('daemon-closed'); }
      if (chunk === 'timeout') throw new DaemonError('daemon-timeout');
      if (chunk === 'closed') throw new DaemonError('daemon-closed');
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > MAX_DAEMON_BYTES) throw new DaemonError('invalid-daemon-reply');
    }
  } finally {
    try { end.close(); } catch { /* gone */ }
  }
}
