/**
 * A static secret handed out under the broker's rules: still bound to a decision, still recorded, still hinted for
 * leak detection. The migration path away from env vars.
 *
 * A static secret has no provider lifetime (it works until it is rotated at the source), so
 * `expiresAt` is null and no requested lifetime sets a ledger expiry for it.
 */
import { credentialHint, type IssuedCredential } from './types';

export function staticCredential(input: { secret: string; header?: string; prefix?: string }): IssuedCredential {
  return {
    provider: 'static',
    secret: input.secret,
    expiresAt: null,
    hint: credentialHint(input.secret),
    scope: { static: true },
    cleanup: null,
    inject: { header: input.header ?? 'authorization', value: `${input.prefix ?? 'Bearer '}${input.secret}` },
  };
}
