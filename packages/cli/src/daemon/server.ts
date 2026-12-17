import { chmodSync, chownSync, lstatSync, mkdirSync, unlinkSync } from 'node:fs';
import { dirname } from 'node:path';
import { nativeAccept, nativeClose, nativeListener, nativeRead, nativeReady, nativeWrite } from './native';
import { DaemonError, MAX_DAEMON_BYTES, parseDaemonRequest, type DaemonReply, type DaemonRequest } from './protocol';

interface Client { fd: number; pid: number; uid: number; input: Buffer; output: Buffer; requested: boolean; done: boolean; deadline: number }

/**
 * The daemon's socket. The user daemon (7.2.2): a directory of its own at 0700, a socket at 0600, and only its own uid
 * served. The system daemon (`governagentsd --system`, run as a separate daemon user) passes `group`: the
 * run directory, which the managed installer made `user:group` 0750, must be exactly that (never created here), the
 * socket is 0660 in that group, so only the group's members can connect, and `allowPeer` decides which uids it serves
 * (the managed accounts, never its own). `handle` gets the peer's kernel pid and uid.
 */
export function startDaemonServer(opts: {
  socket: string; version: string; uid: number;
  handle: (request: DaemonRequest, peerPid: number, peerUid: number) => Promise<DaemonReply>;
  onError: (code: string) => void;
  /** 7.5.1: the socket group's gid (the system daemon); absent for the user daemon. */
  group?: number;
  /** 7.5.1: which peer uids are served; the user daemon serves its own uid only. */
  allowPeer?: (uid: number) => boolean;
}) {
  const dir = dirname(opts.socket);
  const system = opts.group !== undefined;
  if (!system) mkdirSync(dir, { recursive: true, mode: 0o700 });
  let directory;
  try { directory = lstatSync(dir); } catch { throw new DaemonError('unsafe-socket-directory'); }
  if (!directory.isDirectory() || directory.isSymbolicLink() || directory.uid !== opts.uid) throw new DaemonError('unsafe-socket-directory');
  if (system ? directory.gid !== opts.group || (directory.mode & 0o027) : (directory.mode & 0o077)) throw new DaemonError('unsafe-socket-directory');
  const allow = opts.allowPeer ?? ((uid: number) => uid === opts.uid);
  const mask = process.umask(system ? 0o117 : 0o177);
  let fd: number;
  try { fd = nativeListener(opts.socket); } finally { process.umask(mask); }
  if (system) chownSync(opts.socket, opts.uid, opts.group!);
  chmodSync(opts.socket, system ? 0o660 : 0o600);
  const socketInode = lstatSync(opts.socket).ino;
  const clients = new Map<number, Client>();
  const close = (client: Client) => { clients.delete(client.fd); nativeClose(client.fd); };
  let stopped = false;
  const timer = setInterval(() => {
    try {
      if (nativeReady(fd) & 1) {
        const peer = nativeAccept(fd);
        // User daemon: same-user agents share this uid, so this is hygiene, not an isolation boundary. System daemon
        // (7.5.1): only the managed accounts' uids, each served as itself.
        if (!allow(peer.uid) || clients.size >= 64) nativeClose(peer.fd);
        else clients.set(peer.fd, { fd: peer.fd, pid: peer.pid, uid: peer.uid, input: Buffer.alloc(0), output: Buffer.from(JSON.stringify({ version: opts.version }) + '\n'), requested: false, done: false, deadline: Date.now() + 45_000 });
      }
      for (const client of clients.values()) {
        if (client.deadline <= Date.now()) { close(client); continue; }
        const events = nativeReady(client.fd, client.output.length > 0);
        if (events & (8 | 16 | 32)) { close(client); continue; }
        if (client.output.length && events & 4) {
          const written = nativeWrite(client.fd, client.output);
          if (written < 0) { close(client); continue; }
          client.output = client.output.subarray(written);
          if (!client.output.length && client.done) close(client);
        } else if (!client.requested && events & 1) {
          const chunk = Buffer.alloc(8192);
          const read = nativeRead(client.fd, chunk);
          if (read <= 0) { close(client); continue; }
          client.input = Buffer.concat([client.input, chunk.subarray(0, read)]);
          if (client.input.length > MAX_DAEMON_BYTES) { close(client); continue; }
          if (!client.input.includes(10)) continue;
          client.requested = true;
          void (async (): Promise<DaemonReply> => {
            try {
              const text = client.input.toString('utf8').trim();
              let value: unknown;
              try { value = JSON.parse(text); } catch { throw new DaemonError('invalid-request'); }
              return await opts.handle(parseDaemonRequest(value), client.pid, client.uid);
            } catch (e) {
              if (e instanceof DaemonError) return { ok: false, code: e.code, message: e.message };
              opts.onError('request-failed');
              return { ok: false, code: 'daemon-error', message: 'daemon request failed; credential withheld' };
            }
          })().then((reply) => {
            if (!stopped && clients.get(client.fd) === client) {
              client.output = Buffer.from(JSON.stringify(reply) + '\n');
              if (client.output.length > MAX_DAEMON_BYTES) client.output = Buffer.from('{"ok":false,"code":"reply-too-large","message":"credential withheld"}\n');
              client.done = true;
            }
          });
        }
      }
    } catch (e) { opts.onError(e instanceof DaemonError ? e.code : 'socket-error'); }
  }, 5);
  return {
    /** The connections open now (the restart on a replaced binary waits for none). */
    clients: () => clients.size,
    stop() {
      if (stopped) return;
      stopped = true;
      clearInterval(timer);
      nativeClose(fd);
      for (const client of clients.values()) close(client);
      if (lstatSync(opts.socket).ino === socketInode) unlinkSync(opts.socket);
    },
  };
}
