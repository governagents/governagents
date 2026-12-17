/**
 * Leak fingerprints. A grant's `credential_hash` covers the whole secret as issued, which an agent rarely
 * echoes whole: an AWS secret is a JSON blob whose hint is the access key id, and a Postgres secret is a URL whose
 * hint is the role name. Each part an agent could echo on its own gets a hint (its first characters, to find it) and
 * a SHA-256 (to confirm it), stored in `credential_grants.leak_fingerprints`.
 *
 * Open package (Apache-2.0): no dependencies.
 */
import { sha256Hex } from './secrets';
import type { CredentialProvider } from './types';

export interface LeakFingerprint {
  /** Which part of the credential: `aws.accessKeyId`, `aws.secretAccessKey`, `aws.sessionToken`, `postgres.url`, `postgres.password`. */
  part: string;
  /** The first characters of the part (at least 12), used to find it in a response. */
  hint: string;
  /** SHA-256 of the whole part, which confirms a match. */
  hash: string;
}

const HINT_LENGTH = 12;

function fingerprint(part: string, value: string, hintLength = HINT_LENGTH): LeakFingerprint | null {
  if (value.length < hintLength) return null;
  return { part, hint: value.slice(0, hintLength), hash: sha256Hex(value) };
}

/** The parts of an issued credential worth watching on their own; empty for a credential that is one token. */
export function credentialLeakParts(provider: CredentialProvider | string, secret: string): Array<{ part: string; value: string }> {
  const out: Array<{ part: string; value: string }> = [];
  if (provider === 'aws-sts') {
    try {
      const keys = JSON.parse(secret) as { accessKeyId?: unknown; secretAccessKey?: unknown; sessionToken?: unknown };
      if (typeof keys.accessKeyId === 'string') out.push({ part: 'aws.accessKeyId', value: keys.accessKeyId });
      if (typeof keys.secretAccessKey === 'string') out.push({ part: 'aws.secretAccessKey', value: keys.secretAccessKey });
      if (typeof keys.sessionToken === 'string') out.push({ part: 'aws.sessionToken', value: keys.sessionToken });
    } catch {
      // Not the JSON the STS provider returns: nothing more to watch than the whole secret.
    }
  } else if (provider === 'postgres-role') {
    try {
      const url = new URL(secret);
      // The URL from its scheme on (the role sits after it, so the role-name hint never confirms a full URL), and the
      // password, which is what an agent may echo inside another connection string.
      out.push({ part: 'postgres.url', value: secret });
      if (url.password) out.push({ part: 'postgres.password', value: decodeURIComponent(url.password) });
    } catch {
      // Not a URL: only the whole secret is watched.
    }
  }
  return out;
}

export function leakFingerprints(provider: CredentialProvider | string, secret: string): LeakFingerprint[] {
  return credentialLeakParts(provider, secret).map(({ part, value }) => {
    const length = part === 'postgres.url' ? Math.min(value.length, `${new URL(value).protocol}//`.length + 14) : HINT_LENGTH;
    return fingerprint(part, value, length);
  }).filter((f): f is LeakFingerprint => f !== null);
}
