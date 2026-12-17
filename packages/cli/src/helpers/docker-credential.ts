import { homedir } from 'node:os';
import { registryImage } from '@governagents/policy/commands';
import { proxyCredentialRoute } from '@governagents/agent-identity/token-family';
import { readDockerRoutes, type DockerRoute } from '../writers/docker-credential';
import { nativeCredentialDeps, type NativeCredentialDeps } from './native-credential';

export interface DockerCredentialDeps extends NativeCredentialDeps {
  input(): Promise<string>;
  routes(): DockerRoute[];
}
export async function dockerCredentialMain(args: string[], deps: DockerCredentialDeps = {
  ...nativeCredentialDeps('docker'), routes: () => readDockerRoutes(homedir()),
  async input() {
    const chunks: Buffer[] = []; let size = 0;
    for await (const chunk of process.stdin) {
      const bytes = Buffer.from(chunk); size += bytes.length;
      if (size > 4096) throw new Error('Docker credential input too large');
      chunks.push(bytes);
    }
    return Buffer.concat(chunks).toString();
  },
}): Promise<number> {
  try {
    if (args.length !== 1 || !['get', 'store', 'erase'].includes(args[0]!)) throw new Error('expected get, store or erase');
    if (args[0] !== 'get') { await deps.input(); return 0; }
    const text = (await deps.input()).trim();
    if (text.length > 4096 || /[\s\0]/.test(text)) throw new Error('invalid Docker server address');
    const server = new URL(text.includes('://') ? text : `https://${text}`);
    if (server.protocol !== 'https:' || server.username || server.password || server.pathname !== '/' || server.search || server.hash) throw new Error('invalid Docker proxy address');
    const argv = await deps.argv();
    if (argv.length !== 3 || argv[0]?.split('/').at(-1) !== 'docker' || !['pull', 'push'].includes(argv[1]!)) throw new Error('only an exact Docker pull/push command is supported');
    const image = registryImage(argv[2]!);
    if (!image || image.proxyHost !== server.host) throw new Error('Docker image does not name this proxy');
    const routes = deps.routes().filter((route) => route.host === image.host && route.proxy === server.origin);
    if (routes.length !== 1) throw new Error('Docker source mapping is missing or ambiguous');
    const nonce = deps.nonce();
    const credential = await deps.fetch({ op: 'fetch', source: routes[0]!.name, argv, ...(nonce ? { nonce } : {}) });
    if (!['ecr', 'ghcr'].includes(credential.provider) || credential.delivery !== 'proxied' || !proxyCredentialRoute(credential.secret)
      || credential.scope.proxyEndpoint !== server.origin || !credential.expiresAt || Date.parse(credential.expiresAt) <= deps.now()
      || !Number.isFinite(Date.parse(credential.expiresAt))) throw new Error('daemon did not return a valid lease-bound proxy credential');
    deps.out(JSON.stringify({ Username: 'swayantra', Secret: credential.secret }) + '\n'); return 0;
  } catch {
    deps.err('Docker proxy credential refused; run the exact command through your coding agent'); return 1;
  }
}
