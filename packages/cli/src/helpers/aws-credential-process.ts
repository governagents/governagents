import { proxyAwsAccessKeyId, proxyCredentialRoute } from '@governagents/agent-identity/token-family';
import { nativeCredentialDeps, nativeCredentialMain, type NativeCredentialDeps } from './native-credential';
import type { DaemonCredential } from '../daemon/protocol';

/**
 * The AWS CLI's `credential_process` (Version 1 JSON). With `--proxy <origin>` (a proxied source) the output
 * is the lease's dummy keys: the access key id names the lease and the secret access key is its proxy credential,
 * which only the proxy's endpoint verifies. Without `--proxy`, a proxied credential is refused, so a real AWS endpoint
 * never receives a signature made with a proxy credential and the proxy never receives a real session.
 */
export function awsCredentialOutput(credential: DaemonCredential, proxy: string | null = null): Record<string, unknown> {
  const isProxy = credential.delivery === 'proxied' && !!proxyCredentialRoute(credential.secret);
  if (proxy ? !isProxy : credential.delivery === 'proxied' || !!proxyCredentialRoute(credential.secret)) {
    throw new Error(proxy ? 'source is not proxied; refusing to sign for the proxy with its credential' : 'source is proxied; run governagents init to refresh the AWS profile');
  }
  // SessionToken is optional in Version 1: a proxied profile has no session, the proxy holds the real one.
  if (isProxy) return { Version: 1, AccessKeyId: proxyAwsAccessKeyId(credential.secret)!, SecretAccessKey: credential.secret, Expiration: credential.expiresAt };
  return awsSessionOutput(credential);
}

/** A returned (not proxied) source's real role session. */
export function awsSessionOutput(credential: DaemonCredential) {
  if (credential.delivery === 'proxied' || proxyCredentialRoute(credential.secret)) throw new Error('source is proxied; run governagents init to refresh the AWS profile');
  let value: unknown;
  try { value = JSON.parse(credential.secret); } catch { throw new Error('invalid AWS credential from daemon'); }
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !('accessKeyId' in value) || typeof value.accessKeyId !== 'string' || !value.accessKeyId
    || !('secretAccessKey' in value) || typeof value.secretAccessKey !== 'string' || !value.secretAccessKey
    || !('sessionToken' in value) || typeof value.sessionToken !== 'string' || !value.sessionToken) throw new Error('invalid AWS credential from daemon');
  return { Version: 1, AccessKeyId: value.accessKeyId, SecretAccessKey: value.secretAccessKey, SessionToken: value.sessionToken, Expiration: credential.expiresAt };
}

export async function awsCredentialsMain(args: string[], deps: NativeCredentialDeps = nativeCredentialDeps('aws')): Promise<number> {
  return nativeCredentialMain(args, deps, 'aws-sts', awsCredentialOutput, { proxy: true });
}
