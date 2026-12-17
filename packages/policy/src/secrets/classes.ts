/**
 * Confidence, secret classes and provider host sets ("Confidence and class decide the default action" and "Classes that
 * need care").
 *
 * Every secret detector carries three things:
 *
 *   - `confidence`: `high` for provider-prefixed or checksummed live tokens
 *     and private keys; `medium` for context-anchored values (a value next to
 *     a provider's variable name, in a URL's userinfo, an auth header or a
 *     credential flag) and sandbox credentials; `low` for keyword-anchored
 *     values with entropy (a generic `*_TOKEN=` or `password = "…"`).
 *   - `secretClass`: `live` (real access), `sandbox` (a provider's test mode),
 *     `public` (safe to expose by the vendor's own documentation) or
 *     `elevated` (more than ordinary live access: bypasses row-level security,
 *     administers an organisation).
 *   - `providerHosts`: the hosts the provider receives the credential on.
 *     `*.example.com` is any subdomain of example.com (not the apex). An
 *     empty set means no host is the provider's own (a generic assignment, a
 *     private key, a webhook signing secret that is never sent anywhere).
 *
 * This file holds the table for every clean-room rule and every built-in
 * detector that predates the catalog (`SECRET_CLASS_TABLE`), and the context
 * and value refinements the 2.4 class table needs (`classifySecretFinding`).
 * The build pipeline (`scripts/port-secret-rules.ts`) copies a rule's row
 * into `rules.generated.ts` and `manifest.json`; it fails on a rule with no
 * row. Detection never depends on the class: a public key is still detected and
 * still masked in evidence ("Detection and evidence redaction are
 * never switched off").
 *
 * Imports only `./fingerprint` and the id list of `./swayantra-tokens`
 * (neither imports anything at run time), so the hook compiles it in.
 */
import { sha256 } from './fingerprint';
import { SWAYANTRA_TOKEN_RULE_IDS } from './swayantra-tokens';

export type SecretConfidence = 'high' | 'medium' | 'low';
export type SecretClass = 'live' | 'sandbox' | 'public' | 'elevated';
/**
 * A narrower reading of a class in one context:
 *   - `firebase-client`: a Google API key inside a Firebase client config.
 *     - `well-known-emulator`: a credential the vendor publishes for its local
 *     emulator (the Azurite account key), so it is `public`.
 */
export type SecretSubclass = 'firebase-client' | 'well-known-emulator';

export const SECRET_CONFIDENCES: readonly SecretConfidence[] = ['high', 'medium', 'low'];
export const SECRET_CLASSES: readonly SecretClass[] = ['live', 'sandbox', 'public', 'elevated'];
/** Sort key: high first. */
export const CONFIDENCE_RANK: Readonly<Record<SecretConfidence, number>> = { high: 0, medium: 1, low: 2 };

/** What a detector says about every value it finds. */
export interface SecretMeta {
  readonly confidence: SecretConfidence;
  readonly secretClass: SecretClass;
  readonly providerHosts: readonly string[];
}

/** What one finding is, after the context and value refinements. */
export interface SecretClassification extends SecretMeta {
  readonly subclass?: SecretSubclass;
}

const meta = (confidence: SecretConfidence, secretClass: SecretClass, providerHosts: readonly string[]): SecretMeta =>
  Object.freeze({ confidence, secretClass, providerHosts: Object.freeze([...providerHosts]) });

/**
 * A secret with no row: a tenant detector of class `secret`, or a
 * `⟦secret:…⟧` token naming a detector this catalog does not know. Treated as
 * the strictest case ("a token naming an unknown detector counts as a
 * high-confidence secret").
 */
export const UNKNOWN_SECRET: SecretClassification = meta('high', 'live', []);

// ---------------------------------------------------------------------------
// Provider host sets (from each vendor's API documentation)
// ---------------------------------------------------------------------------

/** Stripe's API (`api.stripe.com`) and its other hosts (files, connect, uploads). */
export const STRIPE_HOSTS = ['api.stripe.com', '*.stripe.com'] as const;
/** Clerk's Backend API, which takes `sk_test_` and `sk_live_` keys (Clerk reuses Stripe's prefixes). */
export const CLERK_HOSTS = ['api.clerk.com'] as const;
/** Every Google API, Gemini and Firebase included ("Deny when sent to any host outside `*.googleapis.com`"). */
export const GOOGLE_API_HOSTS = ['*.googleapis.com'] as const;
/**
 * The Gemini endpoints: the Gemini API and Vertex AI, which accepts API keys
 * bound to a service account. This denies a Google key sent to them unless
 * the broker injects it.
 */
export const GEMINI_API_HOSTS = ['generativelanguage.googleapis.com', 'aiplatform.googleapis.com', '*-aiplatform.googleapis.com'] as const;
const SUPABASE_PROJECT_HOSTS = ['*.supabase.co'] as const;
const SUPABASE_MANAGEMENT_HOSTS = ['api.supabase.com'] as const;
const GITHUB_HOSTS = ['github.com', '*.github.com', '*.githubusercontent.com', 'ghcr.io', '*.ghe.com'] as const;
const GITLAB_HOSTS = ['gitlab.com', '*.gitlab.com'] as const;
const VERCEL_HOSTS = ['api.vercel.com', '*.vercel.com', 'ai-gateway.vercel.sh'] as const;
const NETLIFY_HOSTS = ['api.netlify.com', '*.netlify.com'] as const;
const AWS_HOSTS = ['*.amazonaws.com', '*.amazonaws.com.cn', '*.api.aws'] as const;
const AZURE_STORAGE_HOSTS = ['*.core.windows.net', '*.documents.azure.com', '*.core.usgovcloudapi.net', '*.core.chinacloudapi.cn'] as const;
const AZURE_MESSAGING_HOSTS = ['*.servicebus.windows.net', '*.azure-devices.net', '*.servicebus.usgovcloudapi.net', '*.servicebus.chinacloudapi.cn'] as const;
const SLACK_HOSTS = ['slack.com', '*.slack.com'] as const;
const NPM_HOSTS = ['registry.npmjs.org', '*.npmjs.org', 'npmjs.com', '*.npmjs.com'] as const;

/**
 * The row of every clean-room rule and every built-in secret detector. A
 * ported rule (once this is yes) carries its own fields in its
 * rule file instead.
 */
export const SECRET_CLASS_TABLE: Readonly<Record<string, SecretMeta>> = Object.freeze({
  // ── the 2.4 class table ──────────────────────────────────────────────────
  // Stripe `sk_live_`, `rk_live_`, organisation keys and webhook secrets: high, live.
  'secret.stripe-live-key': meta('high', 'live', [...STRIPE_HOSTS, ...CLERK_HOSTS]),
  'secret.stripe-org-key': meta('high', 'live', STRIPE_HOSTS),
  'secret.stripe-webhook-secret': meta('high', 'live', []),
  // Stripe `sk_test_`, `rk_test_` (Clerk reuses `sk_test_`): medium, sandbox.
  'secret.stripe-test-key': meta('medium', 'sandbox', [...STRIPE_HOSTS, ...CLERK_HOSTS]),
  // Stripe and Clerk `pk_`: public.
  'secret.stripe-publishable-key': meta('high', 'public', [...STRIPE_HOSTS, ...CLERK_HOSTS]),
  // Google `AIza…`: a medium credential; `classifySecretFinding` raises it in a Gemini or server context.
  'secret.google-api-key': meta('medium', 'live', GOOGLE_API_HOSTS),
  // Google service-account-bound authorization keys: a context rule until the format is confirmed.
  'secret.google-authorization-key': meta('medium', 'live', GOOGLE_API_HOSTS),
  // Supabase `sb_secret_` and the legacy `service_role` JWT: high, elevated (both bypass row-level security).
  'secret.supabase-secret-key': meta('high', 'elevated', SUPABASE_PROJECT_HOSTS),
  'secret.supabase-service-role-jwt': meta('high', 'elevated', SUPABASE_PROJECT_HOSTS),
  // Supabase `sb_publishable_` and the legacy `anon` JWT: public.
  'secret.supabase-publishable-key': meta('high', 'public', SUPABASE_PROJECT_HOSTS),
  'secret.supabase-anon-jwt': meta('high', 'public', SUPABASE_PROJECT_HOSTS),

  // ── provider-prefixed tokens: high ───────────────────────────────────────
  'secret.heroku-api-key': meta('high', 'live', ['api.heroku.com', '*.heroku.com']),
  'secret.fly-macaroon': meta('high', 'live', ['api.fly.io', '*.fly.io', 'api.machines.dev']),
  'secret.github-fine-grained-pat': meta('high', 'live', GITHUB_HOSTS),
  // The Management API can run SQL as the project's owner, so its token is elevated like `sb_secret_`.
  'secret.supabase-access-token': meta('high', 'elevated', SUPABASE_MANAGEMENT_HOSTS),
  'secret.vercel-personal-token': meta('high', 'live', VERCEL_HOSTS),
  'secret.vercel-integration-token': meta('high', 'live', VERCEL_HOSTS),
  'secret.vercel-app-access-token': meta('high', 'live', VERCEL_HOSTS),
  'secret.vercel-app-refresh-token': meta('high', 'live', VERCEL_HOSTS),
  'secret.vercel-api-key': meta('high', 'live', VERCEL_HOSTS),
  // Admin API keys (`sk-admin-`, `sk-ant-admin…`) are raised to elevated by `classifySecretFinding`.
  'secret.openai-api-key': meta('high', 'live', ['api.openai.com']),
  'secret.anthropic-api-key': meta('high', 'live', ['api.anthropic.com']),
  'secret.huggingface-access-token': meta('high', 'live', ['huggingface.co', '*.huggingface.co']),
  'secret.npm-access-token': meta('high', 'live', NPM_HOSTS),
  'secret.pypi-api-token': meta('high', 'live', ['pypi.org', '*.pypi.org']),
  'secret.gitlab-token': meta('high', 'live', GITLAB_HOSTS),
  'secret.netlify-token': meta('high', 'live', NETLIFY_HOSTS),
  // Catalog v5, from vendor documentation.
  'secret.slack-webhook-url': meta('high', 'live', ['hooks.slack.com']),
  'secret.discord-webhook-url': meta('high', 'live', ['discord.com', '*.discord.com', 'discordapp.com', '*.discordapp.com']),
  'secret.shopify-access-token': meta('high', 'live', ['*.myshopify.com']),
  'secret.google-oauth-access-token': meta('high', 'live', GOOGLE_API_HOSTS),

  // ── key blocks: high (catalog v5 masks the whole block) ──────────────────
  'secret.private-key': meta('high', 'live', []),
  'secret.putty-private-key': meta('high', 'live', []),

  // ── context-anchored values: medium ──────────────────────────────────────
  'secret.railway-token': meta('medium', 'live', ['backboard.railway.com', 'backboard.railway.app', '*.railway.com', '*.railway.app']),
  'secret.database-url-password': meta('medium', 'live', []),
  'secret.cli-credential-flag': meta('medium', 'live', []),
  'secret.curl-user': meta('medium', 'live', []),
  'secret.basic-auth': meta('medium', 'live', []),
  'secret.npmrc-auth': meta('medium', 'live', []),
  'secret.gitlab-session-cookie': meta('medium', 'live', GITLAB_HOSTS),
  'secret.netlify-auth-token': meta('medium', 'live', NETLIFY_HOSTS),
  'secret.azure-account-key': meta('medium', 'live', AZURE_STORAGE_HOSTS),
  'secret.azure-shared-access-key': meta('medium', 'live', AZURE_MESSAGING_HOSTS),
  'secret.azure-sas-signature': meta('medium', 'live', AZURE_STORAGE_HOSTS),
  'secret.aws-secret-access-key': meta('medium', 'live', AWS_HOSTS),
  'secret.aws-session-token': meta('medium', 'live', AWS_HOSTS),
  // Catalog v5: URL userinfo, token headers and Docker's config.json.
  'secret.url-userinfo-password': meta('medium', 'live', []),
  'secret.http-auth-header': meta('medium', 'live', []),
  'secret.docker-config-auth': meta('medium', 'live', []),

  // ── keyword-anchored values with entropy: low ────────────────────────────
  'secret.env-assignment': meta('low', 'live', []),
  'secret.quoted-assignment': meta('low', 'live', []),
  'secret.url-userinfo-token': meta('low', 'live', []),

  // ── built-in detectors that predate the catalog (`LEGACY_SECRET_DETECTORS` in classify.ts) ──
  'secret.aws-access-key': meta('high', 'live', AWS_HOSTS),
  'secret.github': meta('high', 'live', GITHUB_HOSTS),
  'secret.slack': meta('high', 'live', SLACK_HOSTS),
  // A JWT is a bearer credential whose issuer the string does not name.
  'secret.jwt': meta('medium', 'live', []),
  'secret.bearer': meta('medium', 'live', []),
  'secret.assignment': meta('low', 'live', []),

  // ── Govern Agents' own credentials: high on every surface. No host is
  // listed: the control plane's host is per deployment, and an agent has no
  // reason to send a literal Govern Agents token anywhere.
  ...Object.fromEntries(SWAYANTRA_TOKEN_RULE_IDS.map((id) => [id, meta('high', 'live', [])])),
});

// ---------------------------------------------------------------------------
// Hosts
// ---------------------------------------------------------------------------

/** True when `host` is in `hosts` (`*.example.com` matches any subdomain of example.com, not the apex; case-insensitive). */
export function hostInSet(host: string, hosts: readonly string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (h === '') return false;
  for (const p of hosts) {
    const pat = p.toLowerCase();
    if (pat.startsWith('*.')) {
      if (h.length > pat.length - 1 && h.endsWith(pat.slice(1))) return true;
    } else if (pat.startsWith('*-')) {
      // `*-aiplatform.googleapis.com`: a regional endpoint such as us-central1-aiplatform.googleapis.com.
      const tail = pat.slice(1);
      if (h.length > tail.length && h.endsWith(tail) && !h.slice(0, h.length - tail.length).includes('.')) return true;
    } else if (h === pat) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Context and value refinements
// ---------------------------------------------------------------------------

/** Characters each side of a value that the context refinements read. */
export const CONTEXT_WINDOW = 1_024;

/** The context, lower-cased with `_` and `-` removed, so `NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN` reads `nextpublicfirebaseauthdomain`. */
function contextAround(text: string, start: number, end: number): string {
  return text
    .slice(Math.max(0, start - CONTEXT_WINDOW), Math.min(text.length, end + CONTEXT_WINDOW))
    .toLowerCase()
    .replace(/[_-]/g, '');
}

/**
 * Words that show a Google key is a Gemini key (the Gemini API, the GenAI
 * SDKs, Vertex AI) or a server key. Plan 2.4: "High when the context shows a
 * Gemini or server key".
 */
export const GEMINI_OR_SERVER_MARKERS: readonly string[] = ['gemini', 'generativelanguage', 'genai', 'aiplatform', 'vertexai', 'serverkey'];
/** Keys of a Firebase client config (web `firebaseConfig`, `google-services.json`, `GoogleService-Info.plist`, `NEXT_PUBLIC_FIREBASE_*`), normalised as `contextAround` does. */
export const FIREBASE_CONFIG_KEYS: readonly string[] = ['authdomain', 'projectid', 'storagebucket', 'messagingsenderid', 'appid', 'mobilesdkappid', 'googleappid', 'projectnumber', 'databaseurl', 'measurementid'];

/** True when the context around a Google key reads as a Firebase client config: `firebase` and at least two config keys. */
export function looksLikeFirebaseConfig(ctx: string): boolean {
  if (!ctx.includes('firebase')) return false;
  let n = 0;
  for (const k of FIREBASE_CONFIG_KEYS) if (ctx.includes(k) && ++n >= 2) return true;
  return false;
}

const hasMarker = (ctx: string, markers: readonly string[]) => markers.some((m) => ctx.includes(m));

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/**
 * SHA-256 (hex) of credentials the vendor publishes for a local emulator, so
 * they are `public`. Stored as digests so the repository holds no key-shaped
 * literal. The Azurite account key: "Azurite accepts the same well-known
 * account and key used by the legacy Azure Storage Emulator"
 * (https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite).
 */
export const WELL_KNOWN_EMULATOR_DIGESTS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  'secret.azure-account-key': Object.freeze(['0011cc25eb4320717494d2703e8cba85743e71b500283c21c8b88147992f9059']),
});

const ELEVATED_PREFIX: Readonly<Record<string, string>> = { 'secret.openai-api-key': 'admin-', 'secret.anthropic-api-key': 'admin' };

/**
 * What one finding is: its detector's row, refined by the context around it
 * and, where the value is visible, by the value.
 *
 *   - `secret.google-api-key`: high in a Gemini or server context; in a
 *     Firebase client config (and no Gemini context) the `firebase-client`
 *     sub-class.
 *   - `secret.openai-api-key` and `secret.anthropic-api-key`: Admin API keys
 *     are `elevated`.
 *   - `secret.azure-account-key`: the Azurite emulator key is `public`.
 *
 * `value` is null for a `⟦secret:…⟧` token the hook left: the context still
 * refines it, the value cannot. The value refinements here never lower an
 * action (live and elevated are both denied on every surface unless the
 * broker injects them), except the emulator key, which the hook cannot see
 * through a token either way; a refinement that would change the action by
 * value gets its own detector id instead (the Supabase JWTs), so a token
 * carries it.
 *
 * `base` is the detector's row; without one the finding is `UNKNOWN_SECRET`.
 */
export function classifySecretFinding(detector: string, base: SecretMeta | undefined, text: string, start: number, end: number, value: string | null): SecretClassification {
  if (!base) return UNKNOWN_SECRET;
  switch (detector) {
    case 'secret.google-api-key': {
      const ctx = contextAround(text, start, end);
      if (hasMarker(ctx, GEMINI_OR_SERVER_MARKERS)) return GOOGLE_HIGH;
      if (looksLikeFirebaseConfig(ctx)) return FIREBASE_CLIENT;
      return base;
    }
    case 'secret.openai-api-key':
    case 'secret.anthropic-api-key':
      if (value !== null && value.startsWith(ELEVATED_PREFIX[detector]!)) return { ...base, secretClass: 'elevated' };
      return base;
    case 'secret.azure-account-key': {
      const digests = WELL_KNOWN_EMULATOR_DIGESTS[detector];
      if (value !== null && digests && digests.includes(hex(sha256(new TextEncoder().encode(value))))) return { ...base, confidence: 'high', secretClass: 'public', subclass: 'well-known-emulator' };
      return base;
    }
    default:
      return base;
  }
}

const GOOGLE_HIGH: SecretClassification = Object.freeze({ ...SECRET_CLASS_TABLE['secret.google-api-key']!, confidence: 'high' as const });
const FIREBASE_CLIENT: SecretClassification = Object.freeze({ ...SECRET_CLASS_TABLE['secret.google-api-key']!, subclass: 'firebase-client' as const });
