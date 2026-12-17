import { fetchLeaseCredential } from '../daemon/client';
import type { DaemonCredential, DaemonRequest } from '../daemon/protocol';
import { parentCommandArgv } from './process-argv';

export interface NativeCredentialDeps {
  nonce(): string | undefined;
  argv(): Promise<string[]>;
  fetch(request: Extract<DaemonRequest, { op: 'fetch' }>): Promise<DaemonCredential>;
  out(text: string): void;
  err(text: string): void;
  now(): number;
}

/**
 * A lease-bound fetch through the daemon client (`../daemon/client.ts`): the socket on macOS and Linux (7.5.1: the
 * managed daemon's when it runs as a separate user), the pipe on Windows.
 */
export async function fetchNativeCredential(request: Extract<DaemonRequest, { op: 'fetch' }>): Promise<DaemonCredential> {
  return fetchLeaseCredential(request);
}

export function nativeCredentialDeps(command: 'aws' | 'kubectl' | 'docker'): NativeCredentialDeps {
  return {
    nonce: () => process.env.SWAYANTRA_LEASE,
    argv: () => parentCommandArgv(command),
    fetch: fetchNativeCredential,
    out: (s) => { process.stdout.write(s); },
    err: (s) => { process.stderr.write(`governagents ${command} credentials: ${s}\n`); },
    now: () => Date.now(),
  };
}

export async function nativeCredentialMain(
  args: string[], deps: NativeCredentialDeps, provider: string | readonly string[],
  render: (credential: DaemonCredential, proxy: string | null) => Record<string, unknown>,
  options: { proxy?: boolean } = {},
): Promise<number> {
  const proxied = options.proxy && args.length === 4 && args[2] === '--proxy';
  if ((args.length !== 2 && !proxied) || args[0] !== '--source' || !args[1] || args[1].length > 128 || /[\r\n\0]/.test(args[1])) {
    deps.err(options.proxy ? 'expected --source <source name> [--proxy <origin>]' : 'expected --source <source name>'); return 2;
  }
  let proxy: string | null = null;
  if (proxied) {
    try {
      const url = new URL(args[3]!);
      if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/') throw new Error('invalid');
      proxy = url.origin;
    } catch { deps.err('--proxy must be an HTTPS origin'); return 2; }
  }
  const nonce = deps.nonce();
  try {
    const credential = await deps.fetch({ op: 'fetch', source: args[1], argv: await deps.argv(), ...(nonce ? { nonce } : {}) });
    if (!(typeof provider === 'string' ? [provider] : provider).includes(credential.provider) || !credential.secret || credential.expiresAt === null
      || !Number.isFinite(Date.parse(credential.expiresAt)) || Date.parse(credential.expiresAt) <= deps.now()) throw new Error('daemon credential has no valid provider expiry');
    deps.out(JSON.stringify(render(credential, proxy)) + '\n');
    return 0;
  } catch (e) {
    const message = e instanceof Error ? e.message : 'credential request failed';
    deps.err((nonce ? message.split(nonce).join('[redacted]') : message).replace(/[\r\n\0]/g, ' ').slice(0, 400));
    return 1;
  }
}
