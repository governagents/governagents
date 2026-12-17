/**
 * Clean-room rules for the 2.4 class table ("Classes that need care").
 *
 * Written from vendor documentation only, like `clean-room.ts` (assumption 9;
 * this is still open, so nothing is ported). These rules
 * replace the built-in `secret.stripe` and `secret.google-api-key` detectors
 * that predate the catalog, split by class:
 *
 *   - Stripe: `sk_live_`/`rk_live_` (live), `sk_test_`/`rk_test_` (sandbox;
 *     Clerk reuses both prefixes), organisation keys `sk_org_` and webhook
 *     signing secrets `whsec_`, which `secret.stripe` missed, and `pk_` keys
 *     (public, Stripe and Clerk). Masks cover the whole key, prefix included,
 *     as `secret.stripe`'s did (the secret group holds the whole key: the
 *     consuming `PRE` in front of it replaces `\b`, catalog v5).
 *   - Google: `AIza…` keys (a medium credential; `classifySecretFinding`
 *     raises it in a Gemini or server context and marks it `firebase-client`
 *     in a Firebase config), and a context rule for authorization keys bound
 *     to a service account, whose format Google does not document.
 *   - Supabase: `sb_publishable_` keys and the legacy `anon` and
 *     `service_role` JWTs, classed by their `role` claim (`sb_secret_` is in
 *     `clean-room.ts`).
 *
 * Confidence, class and provider hosts for each are in `SECRET_CLASS_TABLE`
 * (`./classes`); the fixtures are under `test/secrets/fixtures/`.
 */
import type { SecretRuleFile } from './rule';
import { PRE } from './clean-room';

const STRIPE_DOCS = ['https://docs.stripe.com/keys'];
const CLERK_DOCS = ['https://clerk.com/docs/guides/development/deployment/production', 'https://clerk.com/docs/reference/backend-api'];
/** A JWT: three base64url segments, the first two starting `eyJ` (`{"`). Bounded so keyword-dense input stays linear. */
const JWT = String.raw`${PRE}(eyJ[0-9A-Za-z_-]{8,128}\.eyJ[0-9A-Za-z_-]{8,1000}\.[0-9A-Za-z_-]{16,512})(?:[^0-9A-Za-z_-]|$)`;
const SUPABASE_DOCS = ['https://supabase.com/docs/guides/api/api-keys', 'https://supabase.com/docs/guides/self-hosting/self-hosted-auth-keys'];

export const CLASS_TABLE_RULES: SecretRuleFile = {
  source: 'clean-room',
  licence: 'Apache-2.0',
  sourceCommit: null,
  rules: [
    {
      id: 'secret.stripe-live-key',
      description: 'Stripe live secret or restricted API key (sk_live_, rk_live_); Clerk production secret keys share the sk_live_ prefix.',
      regex: String.raw`${PRE}((?:sk|rk)_live_[0-9A-Za-z]{8,255})`,
      secretGroup: 1,
      keywords: ['sk_live_', 'rk_live_'],
      entropy: 3,
      stripPrefix: true,
      references: [...STRIPE_DOCS, ...CLERK_DOCS],
      formatVerified: false,
    },
    {
      id: 'secret.stripe-test-key',
      description: 'Stripe sandbox secret or restricted API key (sk_test_, rk_test_); Clerk development secret keys share the sk_test_ prefix. Unrestricted access to that sandbox: only publishable keys are safe to expose.',
      regex: String.raw`${PRE}((?:sk|rk)_test_[0-9A-Za-z]{8,255})`,
      secretGroup: 1,
      keywords: ['sk_test_', 'rk_test_'],
      entropy: 3,
      stripPrefix: true,
      references: [...STRIPE_DOCS, ...CLERK_DOCS],
      formatVerified: false,
    },
    {
      id: 'secret.stripe-org-key',
      description: 'Stripe organisation API key (sk_org_ prefix): works across every account in the organisation.',
      regex: String.raw`${PRE}(sk_org_[0-9A-Za-z_]{16,255})`,
      secretGroup: 1,
      keywords: ['sk_org_'],
      entropy: 3,
      validate: 'not-identifier',
      stripPrefix: true,
      references: ['https://docs.stripe.com/keys', 'https://docs.stripe.com/keys/organization-api-keys'],
      formatVerified: false,
    },
    {
      id: 'secret.stripe-webhook-secret',
      description: 'Webhook endpoint signing secret (whsec_ prefix): forges webhook events the receiver trusts.',
      regex: String.raw`${PRE}(whsec_[0-9A-Za-z+/=]{20,255})`,
      secretGroup: 1,
      keywords: ['whsec_'],
      entropy: 3,
      validate: 'not-identifier',
      stripPrefix: true,
      references: ['https://docs.stripe.com/webhooks'],
      formatVerified: false,
    },
    {
      id: 'secret.stripe-publishable-key',
      description: 'Stripe or Clerk publishable key (pk_live_, pk_test_): public by vendor documentation, still detected and masked in evidence.',
      regex: String.raw`${PRE}(pk_(?:live|test)_[0-9A-Za-z]{8,255})`,
      secretGroup: 1,
      keywords: ['pk_live_', 'pk_test_'],
      entropy: 3,
      stripPrefix: true,
      references: [...STRIPE_DOCS, ...CLERK_DOCS],
      formatVerified: false,
    },
    {
      id: 'secret.google-api-key',
      description: 'Google API key (AIza followed by 35 characters). What it allows depends on restrictions the string does not show; an unrestricted key can call Gemini.',
      regex: String.raw`${PRE}(AIza[0-9A-Za-z_-]{35})(?:[^0-9A-Za-z_-]|$)`,
      secretGroup: 1,
      keywords: ['aiza'],
      stripPrefix: true,
      entropy: 3,
      references: ['https://docs.cloud.google.com/docs/authentication/api-keys', 'https://ai.google.dev/gemini-api/docs/api-key'],
      formatVerified: false,
    },
    {
      id: 'secret.google-authorization-key',
      description: 'Google API key or authorization key (bound to a service account; Google does not document its format) in GEMINI_API_KEY, GOOGLE_API_KEY, an x-goog-api-key header or a keyString field. A context rule until the format is confirmed.',
      regex: String.raw`(?i)(?:\b(?:gemini_api_key|google_api_key|key_?string)["']?[ \t]*[:=]|\bx-goog-api-key["']?[ \t]*:)[ \t]*["']?([0-9A-Za-z._-]{30,512})`,
      secretGroup: 1,
      keywords: ['gemini_api_key', 'google_api_key', 'keystring', 'key_string', 'x-goog-api-key'],
      entropy: 3,
      validate: 'not-identifier',
      references: ['https://ai.google.dev/gemini-api/docs/api-key', 'https://docs.cloud.google.com/docs/authentication/api-keys'],
      formatVerified: false,
    },
    {
      id: 'secret.supabase-publishable-key',
      description: 'Supabase publishable API key (sb_publishable_ prefix): safe to expose by Supabase documentation, still detected and masked in evidence.',
      regex: String.raw`${PRE}sb_publishable_([0-9A-Za-z_-]{20,128})`,
      secretGroup: 1,
      keywords: ['sb_publishable_'],
      entropy: 3,
      validate: 'not-identifier',
      references: SUPABASE_DOCS,
      formatVerified: false,
    },
    {
      id: 'secret.supabase-service-role-jwt',
      description: 'Supabase legacy service_role key: a JWT whose role claim is service_role. Bypasses row-level security.',
      regex: JWT,
      secretGroup: 1,
      keywords: ['eyj'],
      validate: 'jwt-role-service-role',
      stripPrefix: true,
      references: SUPABASE_DOCS,
      formatVerified: true,
    },
    {
      id: 'secret.supabase-anon-jwt',
      description: 'Supabase legacy anon key: a JWT whose role claim is anon. Public by Supabase documentation, still detected and masked in evidence.',
      regex: JWT,
      secretGroup: 1,
      keywords: ['eyj'],
      validate: 'jwt-role-anon',
      stripPrefix: true,
      references: SUPABASE_DOCS,
      formatVerified: true,
    },
  ],
};
