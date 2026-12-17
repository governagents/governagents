import { proxyCredentialRoute } from '@governagents/agent-identity/token-family';
import { nativeCredentialDeps, nativeCredentialMain, type NativeCredentialDeps } from './native-credential';

/**
 * kubectl's exec credential plugin. With `--proxy <origin>` (a proxied source) the token must be a lease-bound
 * proxy credential; without it, a proxied credential is refused, so a cluster never receives a proxy credential and
 * the proxy never receives a cluster token.
 */
export async function kubeCredentialsMain(args: string[], deps: NativeCredentialDeps = nativeCredentialDeps('kubectl')): Promise<number> {
  // An EKS source is proxied only; its proxy credential is checked like any other.
  return nativeCredentialMain(args, deps, ['kubernetes-token', 'eks'], (credential, proxy) => {
    if (/[\r\n\0]/.test(credential.secret)) throw new Error('invalid Kubernetes credential from daemon');
    const isProxy = credential.delivery === 'proxied' && !!proxyCredentialRoute(credential.secret);
    if (proxy ? !isProxy : credential.delivery === 'proxied' || !!proxyCredentialRoute(credential.secret)) {
      throw new Error(proxy ? 'source is not proxied; refusing to send its credential to the proxy' : 'source is proxied; run governagents init to refresh the kubeconfig');
    }
    return { apiVersion: 'client.authentication.k8s.io/v1', kind: 'ExecCredential',
      status: { token: credential.secret, expirationTimestamp: credential.expiresAt } };
  }, { proxy: true });
}
