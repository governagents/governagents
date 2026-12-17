/**
 * Standing-key cleanup: the pure half.
 *
 * A standing key is a long-lived credential found where an agent can read it: committed to a repository, in a
 * laptop's credential files, or in a config file. The inventory (`packages/tenant/src/standing-keys.ts`) keeps one
 * row per key, identified by the tenant-keyed fingerprint the existing secret scanning computes (never the value).
 * This module says, for a finding, which provider the key belongs to, which broker lease source replaces it and
 * where the customer revokes it.
 *
 * The replacements are the broker's short-lived sources (packages/broker): a GitHub App installation token, AWS STS,
 * Kubernetes TokenRequest, a scoped Postgres role, or an OIDC exchange (workload identity federation or trusted
 * publishing at the provider). A key with no short-lived equivalent is suggested `static-inject`: held by the
 * broker and injected into the one request that needs it, so no agent and no file holds it.
 *
 * Govern Agents never revokes a customer's key: `revokeAt` points the customer to the provider's own page, and the
 * inventory records the customer's confirmation.
 *
 * Pure: no I/O, no imports.
 */

export const STANDING_KEY_ORIGINS = ['repo', 'machine', 'config'] as const;
export type StandingKeyOrigin = (typeof STANDING_KEY_ORIGINS)[number];

export const REPLACEMENT_SOURCES = ['github-app', 'aws-sts', 'kubernetes-token', 'postgres-role', 'oidc', 'static-inject'] as const;
export type ReplacementSource = (typeof REPLACEMENT_SOURCES)[number];

/** The broker provider a replacement source is created with (`oidc` is `oauth-exchange`; `static-inject` is `static`). */
export const REPLACEMENT_PROVIDER: Readonly<Record<ReplacementSource, string>> = Object.freeze({
  'github-app': 'github-app',
  'aws-sts': 'aws-sts',
  'kubernetes-token': 'kubernetes-token',
  'postgres-role': 'postgres-role',
  oidc: 'oauth-exchange',
  'static-inject': 'static',
});

/** The credential file types `swayantra scan` reads (`CREDENTIAL_TYPES` in packages/cli/src/scan/credentials.ts). */
export const STANDING_KEY_FILE_TYPES = ['aws', 'npm', 'pypi', 'netrc', 'git-credentials', 'docker', 'kube', 'gh', 'dotenv', 'mcp-config'] as const;
export type StandingKeyFileType = (typeof STANDING_KEY_FILE_TYPES)[number];

export interface KeyProvider {
  /** A short family name: `github`, `aws`, `kubernetes`, `postgres`, `npm`, … or `generic`. */
  provider: string;
  label: string;
  replacement: ReplacementSource;
  /** Why this replacement, in one sentence. */
  why: string;
  /** Where the customer revokes the key: the provider's own page or documentation. */
  revokeAt: string | null;
}

const P = (provider: string, label: string, replacement: ReplacementSource, why: string, revokeAt: string | null): KeyProvider => ({ provider, label, replacement, why, revokeAt });

const GITHUB = P('github', 'GitHub token', 'github-app', 'A GitHub App installation token lasts an hour and is limited to the repositories and permissions the task needs.', 'https://github.com/settings/tokens');
const AWS = P('aws', 'AWS access key', 'aws-sts', 'AWS STS issues temporary credentials for a role, scoped by a session policy and tagged with the agent.', 'https://console.aws.amazon.com/iam/home#/security_credentials');
const KUBE = P('kubernetes', 'Kubernetes token', 'kubernetes-token', 'The Kubernetes TokenRequest API issues a bound service-account token that expires in minutes.', 'https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/');
const POSTGRES = P('postgres', 'Database password', 'postgres-role', 'A scoped Postgres role exists for minutes, inherits only a base role\'s rights and is dropped on revocation.', null);
const oidc = (provider: string, label: string, revokeAt: string | null, how: string): KeyProvider => P(provider, label, 'oidc', how, revokeAt);
const staticInject = (provider: string, label: string, revokeAt: string | null): KeyProvider =>
  P(provider, label, 'static-inject', 'The provider has no short-lived key: hold it in the broker, inject it into the one request that needs it, and rotate it.', revokeAt);

/** Detector id prefix (from ./classify.ts and ./secrets/rules.generated.ts) → provider. Longest prefix wins. */
const DETECTOR_PROVIDERS: ReadonlyArray<[string, KeyProvider]> = [
  ['secret.github', GITHUB],
  ['secret.aws', AWS],
  ['secret.database-url-password', POSTGRES],
  ['secret.url-userinfo-password', POSTGRES],
  ['secret.npm', oidc('npm', 'npm token', 'https://docs.npmjs.com/revoking-access-tokens', 'npm trusted publishing exchanges a CI identity (OIDC) for a short-lived publish token.')],
  ['secret.pypi', oidc('pypi', 'PyPI token', 'https://pypi.org/manage/account/token/', 'PyPI trusted publishing exchanges a CI identity (OIDC) for a short-lived upload token.')],
  ['secret.google', oidc('google', 'Google credential', 'https://console.cloud.google.com/apis/credentials', 'Google workload identity federation exchanges an OIDC identity for a short-lived access token.')],
  ['secret.azure', oidc('azure', 'Azure key', 'https://learn.microsoft.com/azure/storage/common/storage-account-keys-manage', 'Microsoft Entra workload identity federation exchanges an OIDC identity for a short-lived token.')],
  ['secret.gitlab', oidc('gitlab', 'GitLab token', 'https://gitlab.com/-/user_settings/personal_access_tokens', 'GitLab CI ID tokens (OIDC) replace a stored personal access token.')],
  ['secret.docker', oidc('docker', 'Registry password', null, 'Registries such as ECR and GHCR accept short-lived tokens issued from a cloud or CI identity.')],
  ['secret.huggingface', staticInject('huggingface', 'Hugging Face token', 'https://huggingface.co/settings/tokens')],
  ['secret.openai', staticInject('openai', 'OpenAI API key', 'https://platform.openai.com/api-keys')],
  ['secret.anthropic', staticInject('anthropic', 'Anthropic API key', 'https://console.anthropic.com/settings/keys')],
  ['secret.stripe', staticInject('stripe', 'Stripe key', 'https://dashboard.stripe.com/apikeys')],
  ['secret.slack', staticInject('slack', 'Slack token', 'https://api.slack.com/apps')],
  ['secret.shopify', staticInject('shopify', 'Shopify token', null)],
  ['secret.supabase', staticInject('supabase', 'Supabase key', 'https://supabase.com/dashboard/project/_/settings/api')],
  ['secret.vercel', staticInject('vercel', 'Vercel token', 'https://vercel.com/account/tokens')],
  ['secret.netlify', staticInject('netlify', 'Netlify token', 'https://app.netlify.com/user/applications')],
  ['secret.heroku', staticInject('heroku', 'Heroku key', 'https://dashboard.heroku.com/account')],
  ['secret.railway', staticInject('railway', 'Railway token', 'https://railway.com/account/tokens')],
  ['secret.fly', staticInject('fly', 'Fly.io token', 'https://fly.io/user/personal_access_tokens')],
  ['secret.private-key', staticInject('private-key', 'Private key', null)],
  ['secret.putty-private-key', staticInject('private-key', 'Private key', null)],
];

/** Credential file type (from `swayantra scan`) → provider, when the detector does not say. */
const FILE_PROVIDERS: Readonly<Record<StandingKeyFileType, KeyProvider | null>> = {
  aws: AWS,
  npm: oidc('npm', 'npm token', 'https://docs.npmjs.com/revoking-access-tokens', 'npm trusted publishing exchanges a CI identity (OIDC) for a short-lived publish token.'),
  pypi: oidc('pypi', 'PyPI token', 'https://pypi.org/manage/account/token/', 'PyPI trusted publishing exchanges a CI identity (OIDC) for a short-lived upload token.'),
  netrc: null,
  'git-credentials': null,
  docker: oidc('docker', 'Registry password', null, 'Registries such as ECR and GHCR accept short-lived tokens issued from a cloud or CI identity.'),
  kube: KUBE,
  gh: GITHUB,
  dotenv: null,
  'mcp-config': null,
};

const GENERIC = staticInject('generic', 'Long-lived secret', null);

/** Hosts in a netrc / git-credentials entry that name a provider. */
function providerForHost(host: string | null | undefined): KeyProvider | null {
  const h = (host ?? '').toLowerCase();
  if (!h) return null;
  if (h === 'github.com' || h.endsWith('.github.com') || h.endsWith('.ghe.com')) return GITHUB;
  if (h.endsWith('amazonaws.com')) return AWS;
  if (h === 'gitlab.com' || h.endsWith('.gitlab.com')) return DETECTOR_PROVIDERS.find(([p]) => p === 'secret.gitlab')![1];
  if (h === 'registry.npmjs.org') return FILE_PROVIDERS.npm;
  if (h === 'upload.pypi.org' || h === 'pypi.org') return FILE_PROVIDERS.pypi;
  return null;
}

/**
 * The provider and replacement for a finding: the detector first (longest matching prefix), then the credential
 * file type, then the host it is for, else a generic long-lived secret (`static-inject`).
 */
export function keyProviderFor(input: { detector: string | null; fileType?: string | null; host?: string | null }): KeyProvider {
  const detector = input.detector ?? '';
  let best: [string, KeyProvider] | null = null;
  for (const entry of DETECTOR_PROVIDERS) if (detector.startsWith(entry[0]) && (!best || entry[0].length > best[0].length)) best = entry;
  if (best) return best[1];
  const fileType = input.fileType as StandingKeyFileType | undefined;
  if (fileType && fileType in FILE_PROVIDERS && FILE_PROVIDERS[fileType]) return FILE_PROVIDERS[fileType]!;
  return providerForHost(input.host) ?? GENERIC;
}

/** Config files: a key in one of these is reported with origin `config` rather than `repo`. */
const CONFIG_FILE_RE = /(^|\/)(\.env(\.[^/]*)?|[^/]*\.env|\.npmrc|\.pypirc|\.netrc|\.git-credentials|config\.json|kubeconfig|[^/]*\.kubeconfig|[^/]*\.tfvars|[^/]*\.ya?ml|[^/]*\.toml|[^/]*\.ini|[^/]*\.properties|[^/]*\.conf|[^/]*\.cfg|docker-compose[^/]*|\.mcp\.json|mcp\.json|settings\.json)$/i;

/** Whether a repository path is a config file (`.env`, `*.tfvars`, YAML, TOML, …), so its keys count as `config`. */
export function isConfigPath(path: string): boolean {
  return CONFIG_FILE_RE.test(path.replaceAll('\\', '/'));
}

/** A report's location label: at most 300 characters, no control characters. Never a value. */
export function normaliseLocation(location: string): string {
  return location.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, 300);
}

/** A repository reference: `host/owner/name` from a remote URL (`git@github.com:o/r.git`, `https://…/o/r`), lower-cased; null when unreadable. */
export function repoRefFromRemote(remote: string): string | null {
  const s = remote.trim();
  const scp = /^[^@\s]+@([^:\s]+):(.+?)(?:\.git)?\/?$/.exec(s);
  let host: string, path: string;
  if (scp) {
    host = scp[1]!;
    path = scp[2]!;
  } else {
    try {
      const u = new URL(s);
      host = u.hostname;
      path = u.pathname.replace(/^\/+/, '').replace(/\.git\/?$/, '').replace(/\/+$/, '');
    } catch {
      return null;
    }
  }
  if (!host || !path || path.split('/').some((seg) => !seg || seg === '..')) return null;
  return `${host}/${path}`.toLowerCase().slice(0, 200);
}
