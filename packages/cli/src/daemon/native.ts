import { dlopen, FFIType, ptr } from 'bun:ffi';
import { DaemonError } from './protocol';

const darwin = process.platform === 'darwin';
if (!darwin && process.platform !== 'linux') throw new DaemonError('unsupported-platform', 'the unix socket is macOS and Linux only; Windows serves the daemon on a named pipe (./windows-pipe.ts)');

// Bun's public Socket has no fd/peer-credential API. Keep the native ABI at this boundary.
const lib = dlopen(darwin ? '/usr/lib/libSystem.B.dylib' : 'libc.so.6', {
  socket: { args: ['i32', 'i32', 'i32'], returns: 'i32' },
  bind: { args: ['i32', 'ptr', 'u32'], returns: 'i32' },
  listen: { args: ['i32', 'i32'], returns: 'i32' },
  accept: { args: ['i32', 'ptr', 'ptr'], returns: 'i32' },
  fcntl: { args: ['i32', 'i32', 'i32'], returns: 'i32' },
  getsockopt: { args: ['i32', 'i32', 'i32', 'ptr', 'ptr'], returns: 'i32' },
  setsockopt: { args: ['i32', 'i32', 'i32', 'ptr', 'u32'], returns: 'i32' },
  poll: { args: ['ptr', 'u32', 'i32'], returns: 'i32' },
  recv: { args: ['i32', 'ptr', 'u64', 'i32'], returns: FFIType.i64_fast },
  send: { args: ['i32', 'ptr', 'u64', 'i32'], returns: FFIType.i64_fast },
  close: { args: ['i32'], returns: 'i32' },
});
const c = lib.symbols;
const peerId = darwin ? dlopen('/usr/lib/libSystem.B.dylib', {
  getpeereid: { args: ['i32', 'ptr', 'ptr'], returns: 'i32' },
}) : null;
const check = (result: number, code: string): number => {
  if (result < 0) throw new DaemonError(code);
  return result;
};
function configure(fd: number): void {
  check(c.fcntl(fd, 2, 1), 'socket-cloexec-failed');
  const flags = check(c.fcntl(fd, 3, 0), 'socket-flags-failed');
  check(c.fcntl(fd, 4, flags | (darwin ? 4 : 2048)), 'socket-nonblocking-failed');
  if (darwin) check(c.setsockopt(fd, 0xffff, 0x1022, ptr(new Int32Array([1])), 4), 'socket-nosigpipe-failed');
}

export function nativeListener(file: string): number {
  const name = Buffer.from(file);
  if (name.includes(0) || name.length >= (darwin ? 104 : 108)) throw new DaemonError('socket-path-too-long');
  const addr = Buffer.alloc(darwin ? 106 : 110);
  if (darwin) { addr[0] = name.length + 3; addr[1] = 1; }
  else addr.writeUInt16LE(1, 0);
  name.copy(addr, 2);
  const fd = check(c.socket(1, 1, 0), 'socket-create-failed');
  try {
    configure(fd);
    check(c.bind(fd, ptr(addr), name.length + 3), 'socket-bind-failed');
    check(c.listen(fd, 32), 'socket-listen-failed');
    return fd;
  } catch (e) { c.close(fd); throw e; }
}

export function nativeReady(fd: number, write = false): number {
  const poll = Buffer.alloc(8);
  poll.writeInt32LE(fd);
  poll.writeInt16LE(write ? 4 : 1, 4);
  check(c.poll(ptr(poll), 1, 0), 'socket-poll-failed');
  return poll.readInt16LE(6);
}

export function nativeAccept(fd: number): { fd: number; pid: number; uid: number } {
  const accepted = check(c.accept(fd, null, null), 'socket-accept-failed');
  try {
    configure(accepted);
    const info = new Int32Array(darwin ? 1 : 3);
    const length = new Uint32Array([info.byteLength]);
    check(c.getsockopt(accepted, darwin ? 0 : 1, darwin ? 2 : 17, ptr(info), ptr(length)), 'peer-credentials-unavailable');
    if (length[0] !== info.byteLength || info[0]! <= 0) throw new DaemonError('peer-credentials-invalid');
    let uid = info[1]!;
    if (darwin) {
      const user = new Uint32Array(1), group = new Uint32Array(1);
      check(peerId!.symbols.getpeereid(accepted, ptr(user), ptr(group)), 'peer-uid-unavailable');
      uid = user[0]!;
    }
    return { fd: accepted, pid: info[0]!, uid };
  } catch (e) { c.close(accepted); throw e; }
}

export const nativeClose = (fd: number): void => { c.close(fd); };
export function nativeRead(fd: number, buffer: Buffer): number {
  return Number(c.recv(fd, ptr(buffer), buffer.length, 0));
}
export function nativeWrite(fd: number, buffer: Buffer): number {
  return Number(c.send(fd, ptr(buffer), buffer.length, darwin ? 0 : 0x4000));
}
