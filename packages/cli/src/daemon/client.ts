import { createConnection } from 'node:net';
import { currentAccount } from '../hook/config';
import { DaemonError, MAX_DAEMON_BYTES, NO_LEASE, type DaemonCredential, type DaemonReply, type DaemonRequest } from './protocol';
import { daemonSocketFor } from './system-config';

/**
 * The one way a helper (7.3) reaches this account's daemon, by OS. macOS and Linux: the socket (7.2.2), or the managed
 * daemon's when it runs as a separate user (7.5.1, `daemonSocketFor`). Windows: the pipe client
 * (`./windows-client.ts`, through `./windows-calls.ts`): the server's owner and image checked before anything is
 * sent, the daemon started on demand on a user install and through the service control manager on a managed one.
 */
export async function helperDaemonRequest(request: DaemonRequest): Promise<DaemonReply | { version: string }> {
  if (process.platform === 'win32') {
    const { helperRequest } = await import('./windows-calls');
    return helperRequest(request);
  }
  const account = currentAccount();
  if (!account.ok) throw new Error(account.reason);
  return daemonExchange(daemonSocketFor(account.account), request);
}

/** A helper's lease-bound fetch: the credential, or an error with the daemon's reason (`NO_LEASE` when it gave none). */
export async function fetchLeaseCredential(request: Extract<DaemonRequest, { op: 'fetch' }>): Promise<DaemonCredential> {
  const reply = await helperDaemonRequest(request);
  if (!('ok' in reply) || !reply.ok || !reply.credential) throw new Error('ok' in reply && !reply.ok ? reply.message : NO_LEASE);
  return reply.credential;
}

export function daemonExchange(socket: string, request?: DaemonRequest, timeoutMs = 45_000): Promise<DaemonReply | { version: string }> {
  return new Promise((resolve, reject) => {
    const connection = createConnection(socket);
    let buffer = Buffer.alloc(0), greeted = false;
    const timer = setTimeout(() => fail(new DaemonError('daemon-timeout')), timeoutMs);
    function finish(value: DaemonReply | { version: string }) { clearTimeout(timer); connection.destroy(); resolve(value); }
    function fail(error: Error) { clearTimeout(timer); connection.destroy(); reject(error); }
    connection.on('error', () => fail(new DaemonError('daemon-unavailable', 'governagentsd is not reachable; run governagents doctor')));
    connection.on('close', () => fail(new DaemonError('daemon-closed')));
    connection.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > MAX_DAEMON_BYTES) { fail(new DaemonError('invalid-daemon-reply')); return; }
      while (buffer.includes(10)) {
        const at = buffer.indexOf(10), line = buffer.subarray(0, at).toString('utf8');
        buffer = buffer.subarray(at + 1);
        let value: unknown;
        try { value = JSON.parse(line); } catch { fail(new DaemonError('invalid-daemon-reply')); return; }
        if (!value || typeof value !== 'object') { fail(new DaemonError('invalid-daemon-reply')); return; }
        if (!greeted) {
          if (!('version' in value) || typeof value.version !== 'string') { fail(new DaemonError('invalid-daemon-reply')); return; }
          greeted = true;
          if (!request) { finish({ version: value.version }); return; }
          connection.write(JSON.stringify(request) + '\n');
        } else {
          if (!('ok' in value) || typeof value.ok !== 'boolean') { fail(new DaemonError('invalid-daemon-reply')); return; }
          finish(value as DaemonReply);
          return;
        }
      }
    });
  });
}
